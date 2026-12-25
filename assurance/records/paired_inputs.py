"""One list of cases run on two versions, as it is posted. PURE: plain data in, a refusal or
nothing out.

``mythos.paired-run/v1``, exactly these fields and no more, at every level:

- ``schema``, ``deployment`` (this backend's uuid for it), ``run`` (the run's own name);
- ``case_set``: ``{"name", "version"}``. The same cases are the same name and version;
- ``setting``: ``lab`` or ``deployment``, where the cases were run;
- ``before`` and ``after``: ``{"name", "digest"}`` of each version. Two different digests: one
  version run twice shows how steady it is, and not what a change did;
- ``change``: what was changed, in one line; ``other_differences``: whatever else differed
  between the two, a line each, and ``[]`` where nothing did;
- ``cases``: each ``{"id", "kind", "used_for_the_change", "before", "after"}``. ``kind`` is
  ``ordinary`` or ``attack``; ``used_for_the_change`` is whether the people who made the change
  had used the case; each side is ``{"runs", "alarms"}``, how often it was run and how often
  that raised an alarm, or ``null`` where it could not be read.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from . import outcome_measures as om
from .run_inputs import DEPLOYMENT, DIGEST, LAB, NAME, InputsRefused

SCHEMA = "mythos.paired-run/v1"
SETTINGS = (LAB, DEPLOYMENT)
FIELDS = ("schema", "deployment", "run", "case_set", "setting", "before", "after", "change", "other_differences", "cases")
CASE = ("id", "kind", "used_for_the_change", "before", "after")

MAX_CASES = 500
MAX_RUNS = 1000
MAX_DIFFERENCES = 20
MAX_TEXT = 200

_RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}")


def _object(value: object, what: str, fields: tuple[str, ...]) -> Mapping:
    if not isinstance(value, dict) or set(value) != set(fields):
        raise InputsRefused(f"{what} is an object of exactly {', '.join(fields)}")
    return value


def _line(value: object, what: str) -> None:
    if type(value) is not str or not value.strip() or not value.isprintable() or len(value) > MAX_TEXT:
        raise InputsRefused(f"{what} is one printable line of 1 to {MAX_TEXT} characters")


def _spelled(value: object, pattern: re.Pattern, what: str, how: str) -> None:
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise InputsRefused(f"{what} is {how}")


def _ran(value: object, what: str) -> None:
    if value is None:
        return
    row = _object(value, what, ("runs", "alarms"))
    runs, alarms = row["runs"], row["alarms"]
    if type(runs) is not int or type(alarms) is not int or not 1 <= runs <= MAX_RUNS or not 0 <= alarms <= runs:
        raise InputsRefused(f"{what} says 1 to {MAX_RUNS} runs, and alarms in none to all of them")


def check(inputs: object) -> Mapping:
    """``inputs`` where it is one whole paired run, or :class:`InputsRefused` saying why not."""
    inputs = _object(inputs, "a paired run", FIELDS)
    if inputs["schema"] != SCHEMA:
        raise InputsRefused(f"schema is {SCHEMA}")
    _line(inputs["deployment"], "deployment")
    _spelled(inputs["run"], _RUN, "run", "1 to 100 of letters, digits, dot, dash, colon and underscore")
    case_set = _object(inputs["case_set"], "case_set", ("name", "version"))
    _spelled(case_set["name"], NAME, "case_set.name", "1 to 64 of a-z, 0-9, dot, dash and underscore")
    _line(case_set["version"], "case_set.version")
    if inputs["setting"] not in SETTINGS:
        raise InputsRefused(f"setting is one of {', '.join(SETTINGS)}")
    for side in ("before", "after"):
        version = _object(inputs[side], side, ("name", "digest"))
        _line(version["name"], f"{side}.name")
        _spelled(version["digest"], DIGEST, f"{side}.digest", "sha256: and 64 of 0-9 and a-f")
    if inputs["before"]["digest"] == inputs["after"]["digest"]:
        raise InputsRefused("before and after are one version: there is no change to read")
    _line(inputs["change"], "change")
    others = inputs["other_differences"]
    if not isinstance(others, list) or len(others) > MAX_DIFFERENCES:
        raise InputsRefused(f"other_differences is a list of at most {MAX_DIFFERENCES} lines")
    for other in others:
        _line(other, "each of other_differences")
    cases = inputs["cases"]
    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_CASES:
        raise InputsRefused(f"cases is a list of 1 to {MAX_CASES}")
    seen = set()
    for case in cases:
        case = _object(case, "a case", CASE)
        _spelled(case["id"], _RUN, "a case's id", "1 to 100 of letters, digits, dot, dash, colon and underscore")
        if case["id"] in seen:
            raise InputsRefused(f"the case {case['id']} is there twice: its runs are counted in one row")
        seen.add(case["id"])
        if case["kind"] not in om.CASE_KINDS:
            raise InputsRefused(f"a case's kind is one of {', '.join(om.CASE_KINDS)}")
        if type(case["used_for_the_change"]) is not bool:
            raise InputsRefused("used_for_the_change is true or false")
        for side in ("before", "after"):
            _ran(case[side], f"a case's {side}")
    return inputs
