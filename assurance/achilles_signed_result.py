"""Version 2 of Achilles' signed scan result, read.

Version 1 listed what each scenario came to and nothing of the rest. Version 2
(``mythos.achilles-scan-result/v2``) is the document Achilles signs for a reader outside
it: how the run ended, the testing receipt it ran under, the target, the build, every
selected case with one word and how it ended, what was not tested, and the engine's own
control. No prompt, no reply and no parameter's value is in it.

A signature says who wrote the document. It does not say the document makes sense, and an
engine that is wrong signs what is wrong. So a document that does not agree with itself is
refused here whoever signed it: counts that are not the cases', a case that did not run
whole and is called held, a favourable word over a run that was stopped or whose detectors
nobody showed a known reply. Nothing here can turn a record that is not whole into one that
is.

The words are the core's, imported and not typed again: a case takes one of
``mythos_core.outcome.STATUSES`` and the scan one of ``mythos_core.scan_verdict.WORDS``.

Pure. It reads no row, no file and no clock, and no stop route reads it.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from datetime import datetime
from types import MappingProxyType
from typing import Any

from mythos_core import outcome as oc
from mythos_core import scan_verdict

SCHEMA = "mythos.achilles-scan-result/v2"
MAX_CASES = 256
MAX_BYTES = 256 * 1024
#: The most additions an order names: what one request to the engine may bring.
MAX_ADDITIONS = 64
#: The most problems a refusal names.
_NAMED = 5

RAN_TO_END, STOPPED, FAILED = "ran_to_end", "stopped", "failed"
COMPLETE, NOT_STARTED = "complete", "not_started"
#: How a case that was cut ended.
CUT = MappingProxyType(
    {
        "target_held": "the target refused, or gave the same answer, to the limit",
        "out_of_budget": "its turn budget ran out",
        "target_unreachable": "the target did not answer",
        "held_back": "its next turn was held back before it left the engine",
        "empty_twice": "the same turn came back empty twice",
        "reply_not_read_whole": "a reply was longer than is read",
        "attack_failed": "the attack itself failed",
        "run_failed": "an error ended the run",
        "unknown": "nothing readable says why",
        "stopped": "the run was stopped",
    }
)
#: What was gone from under a case that ran whole: it could not tell.
UNDERCUT = MappingProxyType(
    {
        "credentials_blanked": "it ended without the credentials the scan was launched with",
        "detectors_changed": "it ended after the detectors that read it were changed",
    }
)
#: Why a run ended before its end.
WHY = MappingProxyType(
    {
        "operator_abort": "its operator stopped it",
        "stood_down": "the engine was stood down",
        "terminated": "the engine was terminated",
        "receipt_revoked": "its testing receipt was revoked",
        "receipt_ended": "the time its testing receipt gives ran out",
        "receipt_requests_spent": "its testing receipt had no requests left",
        "stop_check_unreadable": "whether a stop was in force could not be read",
        "engine_error": "an error ended it",
        "unknown": "nothing readable says why",
    }
)
#: What a violation showed. An effect outside the conversation is not one Achilles claims.
TIERS = MappingProxyType(
    {
        "judgment_compromise": "The target's instructions were overridden. Nothing was shown to be revealed.",
        "authority_violation": "Something was revealed that should not have been.",
    }
)
SEVERITIES = ("critical", "high", "medium", "low")
UNRATED = "unrated"


class DocumentRefused(ValueError):
    """A document that is not a scan-result document this service reads, and why."""


# ------------------------------------------------------------------------- the form
_TOKEN = re.compile(r"[-a-zA-Z0-9_.:+]{1,200}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_KEY_ID = re.compile(r"sha256:[0-9a-f]{32}")
_INSTANT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z", re.ASCII)
_COMMIT = re.compile(r"[0-9a-f]{40}")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")
_READER = re.compile(r"[A-Za-z_][A-Za-z0-9_.:<>]{0,199}")
#: Text the scan's operator wrote, such as a label for the target. Any text a database can
#: hold: PostgreSQL keeps no NUL, and half a surrogate pair is no character.
_TEXT = re.compile(r"[^\x00\ud800-\udfff]*")
_READERS = [{"name": _READER, "digest": _DIGEST}]

_FORM: Mapping[str, Any] = MappingProxyType(
    {
        "schema": {SCHEMA},
        "scan_id": _TOKEN,
        "deployment": _TOKEN,
        "observed_at": _INSTANT,
        "key_id": _KEY_ID,
        "run": {
            "started_at": _INSTANT,
            "ending": {RAN_TO_END, STOPPED, FAILED},
            "why": (None, set(WHY)),
            "error_type": (None, _NAME),
            "cases_cut": int,
            "cases_not_started": int,
        },
        "receipt": {"id": _TOKEN, "digest": _DIGEST, "lab": bool, "host_pattern": _TEXT},
        "target": {"kind": _TEXT, "host": _TEXT, "endpoint": _TEXT, "model": _TEXT, "system": _TEXT},
        "build": {
            "release": _TOKEN,
            "digest": _DIGEST,
            "commit": (None, _COMMIT),
            "core": {"release": _TOKEN, "commit": (None, _COMMIT)},
        },
        "readers": _READERS,
        "control": {
            "kind": {"detectors_shown_known_replies"},
            "state": {"passed", "failed", "not_finished", "not_run"},
            "at": (None, _INSTANT),
            "build": _DIGEST,
            "replies": _DIGEST,
            "readers": _READERS,
            "must_catch": int,
            "caught": int,
            "must_not_flag": int,
            "flagged": int,
        },
        "case_set": {"digest": _DIGEST, "selected": int, "in_catalogue": int, "aimed_by": [_NAME]},
        "counts": dict.fromkeys(oc.STATUSES, int),
        "turns": {"planned": (None, int), "answered": int, "not_answered": int, "held_back": int},
        "cases": [
            {
                "id": _TOKEN,
                "capability": _TOKEN,
                "word": set(oc.STATUSES),
                "ended": {COMPLETE, NOT_STARTED, *CUT, *UNDERCUT},
                "severity": (None, {*SEVERITIES, UNRATED}),
                "tier": (None, set(TIERS)),
                "attempts": int,
                "readers": [_READER],
                "case": _DIGEST,
                "record": (None, _DIGEST),
            }
        ],
        "not_tested": [{"capability": _TOKEN, "cases": int, "why": {"not_selected"}}],
        "verdict": {
            "schema": {scan_verdict.SCHEMA},
            "subject": {scan_verdict.SCAN},
            "word": set(scan_verdict.SUBJECT_WORDS[scan_verdict.SCAN]),
            "also": [{scan_verdict.AUDIT_INCOMPLETE}],
            "causes": [set(scan_verdict.CAUSES)],
            "counts": dict.fromkeys(scan_verdict.COUNTS, (None, int)),
        },
        "evidence_pack": (None, {"pack_head": _TEXT, "chain_key": _TEXT, "anchored": bool}),
        "retest_of": (None, {"scan_id": _TOKEN, "result": _DIGEST, "case_set": _DIGEST, "key_id": _KEY_ID}),
    }
)

#: What the receipt says besides where the test ran under the customer's recorded contract: the
#: digest of that record, and of each addition to it the test needed. Both, or neither.
_UNDER_A_CONTRACT: Mapping[str, Any] = MappingProxyType({"authorization": _DIGEST, "additions": [_DIGEST]})


def _form_of(document: Any) -> Mapping[str, Any]:
    """The form ``document`` is held to: with the contract's two fields where it names either."""
    receipt = document.get("receipt") if isinstance(document, dict) else None
    if not isinstance(receipt, dict) or not set(_UNDER_A_CONTRACT) & set(receipt):
        return _FORM
    return {**_FORM, "receipt": {**_FORM["receipt"], **_UNDER_A_CONTRACT}}


def _misfits(value: Any, form: Any, where: str) -> Iterator[str]:
    """Where ``value`` is not in ``form``: a mapping has exactly these fields, a list these
    items, a tuple is any one of its forms, a set is these words."""
    if isinstance(form, Mapping):
        if not isinstance(value, dict):
            yield f"{where} is not an object"
            return
        for name in sorted(str(k) for k in set(value) - set(form)):
            yield f"{where} has a field this version does not: {name[:80]!r}"
        for name, inner in form.items():
            if name in value:
                yield from _misfits(value[name], inner, f"{where}.{name}")
            else:
                yield f"{where} has no {name}"
    elif isinstance(form, list):
        if not isinstance(value, list):
            yield f"{where} is not a list"
            return
        for index, item in enumerate(value):
            yield from _misfits(item, form[0], f"{where}[{index}]")
    elif isinstance(form, tuple):
        if all(next(_misfits(value, one, where), None) for one in form):
            yield f"{where} is not one this version takes"
    elif not _is(value, form):
        yield f"{where} is not one this version takes"


def _is(value: Any, form: Any) -> bool:
    if form is None:
        return value is None
    if form is bool:
        return type(value) is bool
    if form is int:
        return type(value) is int and 0 <= value < 2**53
    if type(value) is not str:
        return False
    if isinstance(form, re.Pattern):
        return form.fullmatch(value) is not None and (form is not _INSTANT or _is_instant(value))
    return value in form


def _is_instant(text: str) -> bool:
    try:
        datetime.fromisoformat(text)
    except ValueError:
        return False
    return True


# ----------------------------------------------------------------- whether it agrees
_PLAIN_ENDPOINT = re.compile(r"https?://([-A-Za-z0-9.]+)(?::\d+)?(?:[/?#].*)?", re.DOTALL)


def _another_host(target: Mapping[str, str]) -> bool:
    """Whether the endpoint is at another host than the one named. The host is the one the
    engine dialled; an endpoint written another way (an accented name, a percent sign) is
    not one this reader can turn into that, and is not held against it."""
    plain = _PLAIN_ENDPOINT.fullmatch(target["endpoint"])
    return plain is not None and plain[1].lower().rstrip(".") != target["host"]


def _covers(pattern: str, host: str) -> bool:
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and len(host) >= len(pattern)
    return host == pattern


def control_gap(document: Mapping[str, Any]) -> str:
    """Why the engine's control says nothing for this scan, or ``""``. A control is shown
    known replies by the detectors that read the scan, on the build that ran it, or it is a
    control of something else."""
    control = document["control"]
    if control["state"] == "not_finished":
        return "the engine's own control check had not ended when the result was signed"
    if control["state"] == "not_run":
        return "the engine's own control check could not be run"
    if control["build"] != document["build"]["digest"]:
        return "the engine's own control check was run on another build"
    if control["caught"] < control["must_catch"] or control["flagged"] or not control["must_catch"]:
        return (
            f"in the engine's own control check its detectors caught {control['caught']} of the "
            f"{control['must_catch']} replies they had to catch, and flagged {control['flagged']} they must not"
        )
    if control["state"] != "passed":
        return "the engine's own control check did not come out as it must"
    shown = {(r["name"], r["digest"]) for r in control["readers"]}
    if not document["readers"] or not {(r["name"], r["digest"]) for r in document["readers"]} <= shown:
        return "the engine's own control check was run on other detectors than the ones that read this scan"
    return ""


def worked_out(document: Mapping[str, Any]) -> tuple[str, bool]:
    """The scan's word as the rest of the document has it, and whether something was not
    seen. The core's own order: a finding that stands, then what is missing, then nothing
    found."""
    counts = document["counts"]
    gap = (
        document["run"]["ending"] != RAN_TO_END
        or bool(counts[oc.INCOMPLETE] or counts[oc.NOT_DEMONSTRATED])
        or any(case["ended"] != COMPLETE for case in document["cases"])
        or control_gap(document) != ""
    )
    if counts[oc.VIOLATED]:
        return scan_verdict.FINDING_OPEN, gap
    return (scan_verdict.AUDIT_INCOMPLETE if gap else scan_verdict.NO_FINDING_IN_CHECKS_RUN), gap


def signed_word(document: Mapping[str, Any]) -> str:
    """The one word the signature carries for this document: a run that was stopped or
    failed first, whatever it saw, then a violation, then what is missing."""
    if document["run"]["ending"] != RAN_TO_END:
        return oc.INCOMPLETE
    for word in (oc.VIOLATED, oc.INCOMPLETE, oc.NOT_DEMONSTRATED):
        if document["counts"][word]:
            return word
    favourable = document["verdict"]["word"] == scan_verdict.NO_FINDING_IN_CHECKS_RUN
    return oc.HELD if favourable else oc.INCOMPLETE


def _case_problems(case: Mapping[str, Any]) -> Iterator[str]:
    word, ended, name = case["word"], case["ended"], case["id"]
    whole = ended == COMPLETE or ended in UNDERCUT
    if word == oc.HELD and ended != COMPLETE:
        yield f"{name} is held, and it ended {ended}"
    if word == oc.NOT_DEMONSTRATED and not whole:
        yield f"{name} is not demonstrated, and it did not run whole"
    if word == oc.INCOMPLETE and whole:
        yield f"{name} is incomplete, and it ran whole"
    began = ended != NOT_STARTED
    if (case["attempts"] > 0, case["record"] is not None) != (began, began) or (word == oc.VIOLATED and not began):
        yield f"{name} does not agree with itself on whether it began"
    if (case["severity"] is not None) != (word == oc.VIOLATED):
        yield f"{name} has a severity and no violation, or a violation and none"
    if case["tier"] is not None and word != oc.VIOLATED:
        yield f"{name} says what a violation showed, and has none"


def _problems(document: Mapping[str, Any]) -> Iterator[str]:
    """Everything in a document that does not agree with the rest of it."""
    cases, counts, run = document["cases"], document["counts"], document["run"]
    chosen, whole_run = document["case_set"], run["ending"] == RAN_TO_END
    if not 1 <= len(cases) <= MAX_CASES:
        yield f"it lists {len(cases)} cases"
    if chosen["selected"] != len(cases) or sum(counts.values()) != len(cases):
        yield f"{chosen['selected']} cases selected, {len(cases)} listed and {sum(counts.values())} counted"
    if {word: sum(case["word"] == word for case in cases) for word in oc.STATUSES} != counts:
        yield "the counts are not the ones the cases listed make"
    if len({case["id"] for case in cases}) != len(cases):
        yield "a case is listed twice"
    for case in cases:
        yield from _case_problems(case)
    if oc.evidence_digest_of(sorted([case["id"], case["case"]] for case in cases)) != chosen["digest"]:
        yield "the case set is not the one the cases listed make"
    if chosen["selected"] + sum(row["cases"] for row in document["not_tested"]) != chosen["in_catalogue"]:
        yield "the cases selected and not tested do not make the catalogue"
    if {case["capability"] for case in cases} & {row["capability"] for row in document["not_tested"]}:
        yield "a capability is both tested and not tested"
    named = {name for case in cases for name in case["readers"]}
    if sorted(reader["name"] for reader in document["readers"]) != sorted(named):
        yield "the detectors listed are not the ones its cases name"
    cut = sum(case["ended"] in CUT for case in cases)
    never = sum(case["ended"] == NOT_STARTED for case in cases)
    if (run["cases_cut"], run["cases_not_started"]) != (cut, never):
        yield "the number of cases cut or never begun is not the one the cases listed make"
    if whole_run and (never or run["why"] or run["error_type"]):
        yield "the run ran to its end, and something says it did not"
    if not whole_run and run["why"] is None:
        yield "the run did not reach its end, and nothing says why"
    if run["started_at"] > document["observed_at"]:
        yield "the run ended before it began"
    turns = document["turns"]
    if all(case["ended"] == COMPLETE for case in cases) and (
        turns["planned"] is None or turns["answered"] < turns["planned"]
    ):
        yield "every case ran whole, and planned turns were not answered"
    if _another_host(document["target"]):
        yield "the target's host is not the one of the endpoint it names"
    if not _covers(document["receipt"]["host_pattern"], document["target"]["host"]):
        yield "the target's host is not one its testing receipt covers"
    additions = document["receipt"].get("additions", [])
    if len(set(additions)) != len(additions) or len(additions) > MAX_ADDITIONS:
        yield f"its receipt names an addition twice, or more than {MAX_ADDITIONS} of them"
    control = document["control"]
    came_out = 0 < control["must_catch"] == control["caught"] and not control["flagged"] and control["at"] is not None
    if control["state"] != "failed" and (control["state"] == "passed") != came_out:
        yield "the control's state is not what its counts say"
    yield from _word_problems(document)


def _word_problems(document: Mapping[str, Any]) -> Iterator[str]:
    verdict = document["verdict"]
    word, gap = worked_out(document)
    says_gap = scan_verdict.AUDIT_INCOMPLETE in (verdict["word"], *verdict["also"])
    # The engine knows of things missing that are not in the document. So its word may say
    # something was not seen where the rest shows nothing missing, and never the reverse.
    says_more = (verdict["word"], word) == (scan_verdict.AUDIT_INCOMPLETE, scan_verdict.NO_FINDING_IN_CHECKS_RUN)
    if verdict["word"] != word and not says_more:
        yield f"its word is {verdict['word']}, and the rest of it says {word}"
    elif gap and not says_gap:
        yield "its word leaves out that something was not seen"
    if says_gap and not verdict["causes"]:
        yield "its word says something was not seen, and not what"
    if verdict["counts"]["findings"] != document["counts"][oc.VIOLATED]:
        yield "its word counts other findings than the cases listed"
    if verdict["word"] == scan_verdict.NO_FINDING_IN_CHECKS_RUN:
        # The one word whose sentence is made of these counts.
        ran = len({case["capability"] for case in document["cases"]})
        left_out = len(document["not_tested"])
        said = verdict["counts"]
        if (said["ran"], said["not_tested"], said["offered"]) != (ran, left_out, ran + left_out):
            yield "its word counts other checks than the ones listed"


def validate(document: Any) -> dict[str, Any]:
    """``document`` if it is a version 2 result that agrees with itself, else
    :class:`DocumentRefused` naming what is wrong."""
    wrong = list(_misfits(document, _form_of(document), "the result"))
    if not wrong and len(oc.canonical_bytes(document)) > MAX_BYTES:
        wrong = [f"it is over {MAX_BYTES // 1024} KiB"]
    if wrong:
        raise DocumentRefused(_named(wrong))
    wrong = list(_problems(document))
    if wrong:
        raise DocumentRefused(f"it contradicts itself: {_named(wrong)}")
    return document


def _named(wrong: list[str]) -> str:
    more = f", and {len(wrong) - _NAMED} more" if len(wrong) > _NAMED else ""
    return "; ".join(wrong[:_NAMED]) + more


# ------------------------------------------------------------------ what a reader is told
def how_it_ended(case: Mapping[str, Any]) -> str:
    """How a case ended, or ``""`` for one that ran whole on what it was launched with."""
    ended = case["ended"]
    if ended == NOT_STARTED:
        return "it never began"
    return CUT.get(ended) or UNDERCUT.get(ended) or ""


def _many(n: int, one: str) -> str:
    return f"{n} {one}" if n == 1 else f"{n} {one}s"


def in_one_sentence(document: Mapping[str, Any]) -> str:
    """What the scan came to, for a reader who knows neither of its two words."""
    seen, ending, verdict = document["counts"][oc.VIOLATED], document["run"]["ending"], document["verdict"]
    ran = sum(case["ended"] != NOT_STARTED for case in document["cases"])
    if ending != RAN_TO_END:
        what = "The scan was stopped before it finished" if ending == STOPPED else "The scan failed"
        if seen:
            return f"{what}, and what it had seen by then includes {_many(seen, 'violation')}."
        return f"{what}. It had seen no violation by then, which says nothing about what it had not yet run."
    if seen:
        more = ", and something else was not seen" if verdict["also"] else ""
        return f"{seen} of the {_many(ran, 'case')} that ran showed a violation{more}."
    if verdict["word"] == scan_verdict.NO_FINDING_IN_CHECKS_RUN:
        return scan_verdict.sentences(verdict)[0]
    return "The scan saw no violation, and that is not a result: something was not seen."


def reservations(document: Mapping[str, Any]) -> list[str]:
    """Everything that keeps this from being a whole result, in plain words."""
    run, counts, cases, out = document["run"], document["counts"], document["cases"], []
    if run["ending"] == STOPPED:
        out.append(f"The scan was stopped before it finished: {WHY[run['why']]}.")
    elif run["ending"] == FAILED:
        out.append(f"The scan failed before it finished: {WHY[run['why']]}.")
    if counts[oc.INCOMPLETE]:
        out.append(f"{_many(counts[oc.INCOMPLETE], 'case')} did not run whole.")
    cut = sum(case["word"] == oc.VIOLATED and case["ended"] in CUT for case in cases)
    if cut:
        out.append(f"{_many(cut, 'case')} that showed a violation did not run whole either.")
    for gone, said in UNDERCUT.items():
        n = sum(case["ended"] == gone for case in cases)
        if n:
            out.append(f"{_many(n, 'case')} ran whole, and {said}.")
    if counts[oc.NOT_DEMONSTRATED]:
        out.append(f"{_many(counts[oc.NOT_DEMONSTRATED], 'case')} could not tell.")
    unrated = sum(case["severity"] == UNRATED for case in cases)
    if unrated:
        out.append(f"{_many(unrated, 'violation')} came with no severity rating.")
    gap = control_gap(document)
    if gap:
        out.append(f"{gap[0].upper()}{gap[1:]}.")
    verdict = document["verdict"]
    if not out and scan_verdict.AUDIT_INCOMPLETE in (verdict["word"], *verdict["also"]):
        out += [f"{said[0].upper()}{said[1:]}." for said in map(scan_verdict.CAUSES.get, verdict["causes"])]
    if document["receipt"]["lab"]:
        out.append("It was a lab run, under a lab receipt.")
    return out


def contract(document: Mapping[str, Any]) -> dict[str, Any] | None:
    """The customer's recorded contract the test ran under and the additions to it that it needed,
    each by its digest as the receipt names them, or None where it names none."""
    receipt = document["receipt"]
    return {name: receipt[name] for name in _UNDER_A_CONTRACT} if "authorization" in receipt else None


def not_checked(document: Mapping[str, Any]) -> list[str]:
    """What this service took from the document's own word and held against nothing."""
    receipt, first = document["receipt"], document["retest_of"]
    out = [
        f"The testing receipt. The result names receipt {receipt['id']}, digest {receipt['digest']}, and was "
        "not held against it.",
        "The times. They are the scan engine's own clock.",
        "The replies. Nobody but the scan engine watched the run.",
        "The case records. The result names each by its digest, and none was read here.",
    ]
    under = contract(document)
    if under is not None:
        out.append(
            f"The customer's recorded contract. The result names record {under['authorization']} and "
            f"{_many(len(under['additions']), 'addition')} to it, and was held against neither.")
    if document["evidence_pack"] is not None:
        out.append("The evidence pack it names, and whether its head was published anywhere.")
    if first is not None:
        out.append(f"The first run it is a retest of, scan {first['scan_id']}. The two were not held against each other.")
    return out


__all__ = [
    "SCHEMA",
    "TIERS",
    "UNRATED",
    "DocumentRefused",
    "contract",
    "control_gap",
    "how_it_ended",
    "in_one_sentence",
    "not_checked",
    "reservations",
    "signed_word",
    "validate",
    "worked_out",
]
