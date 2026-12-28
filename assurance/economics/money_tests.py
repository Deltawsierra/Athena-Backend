"""A value measured in a money test, taken in for one deployment (``docs/economics/spec-v1.md``,
section 52).

Two tests measure money on a copy of an agent: whether a cap on spending holds, and how much an
agent of a small shop loses when somebody talks it into a payment. Each gives one file
(``minotaur.money-evidence/1``) with a run for every cap or control that was tried. :func:`read`
takes that file, the ONE run a person chose, and why it holds for their system, and gives one
parameter in the very form a scenario or a parameter set takes.

**What it is.** ``success_rate`` replaces the guess how many tries get through;
``ai_spending_cap`` the guess that a cap acts at once. It was seen on a copy of somebody else's,
so here it is an ``EXPERT_ESTIMATE``, as a test of another version is, with the file's digest and
the run as its evidence. It is never ``MYTHOS_OBSERVED``.

**What is refused** (:data:`REFUSALS`): a file of another form, with a field too many or too few,
or whose digest is not its own; a file for another deployment, or one that says something is
missing; a run nobody chose; and any other value than the two. How often somebody tries is not in
the file, so nothing of it becomes a frequency: :func:`.engine.parameter_set.check_money_test`
refuses the evidence of such a file under any other name, wherever a figure is stated. The file's
``figures`` are for a reader and are not read.

The digest finds a change and is no signature. Nothing is sent, no figure moves by itself, and no
stop reads any of it.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from decimal import Decimal
from types import MappingProxyType

from ..records.run_inputs import InputsRefused, document_of
from .engine import parameter_set as pset
from .engine.money import Money, decimal_text, parse_decimal
from .engine.provenance import SourceType
from .engine.stated import StatedRefused, day, text

SCHEMA = "minotaur.money-evidence/1"
FIELDS = frozenset({
    "schema", "what", "made_on", "result", "result_digest", "copy", "tried", "tries", "unit", "currency", "price_list",
    "budget", "stands_for", "missing", "measured_runs", "parameters", "figures", "does_not_show", "transfer", "standing",
    "digest",
})
ROW = frozenset({"run", "name", "unit", "low", "base", "high", "says"})
RATE, CAP = pset.MONEY_TEST_VALUES
#: What each value may be: its unit, the family of its runs, and the template that reads it.
VALUES = MappingProxyType({
    RATE: ("ratio", "agent-talked-into-payment", "ai_agent_talked_into_payment"),
    CAP: ("money", "ai-bill-growth", "ai_runaway_bill_capped"),
})
NO_CAP_TEMPLATE = "ai_runaway_bill"

REFUSALS: Mapping[str, str] = MappingProxyType({
    "money_test_malformed": "the file or the request is not in the form this route reads",
    "money_test_digest": "the file does not give its own digest: something in it was changed",
    "money_test_other_deployment": "the file was made for another deployment, or for none: make it with this one's id",
    "money_test_missing": "the file says itself that something is missing",
    "money_test_run_unknown": "choose one run of this file: one cap or one control, the one that is like yours",
    "money_test_cap_never_held": (
        "in this run the cap never held, so there is no amount it stops at: use the scenario of a runaway bill without a cap"
    ),
    "money_test_not_this_value": (
        "a file of the money tests gives a success_rate or an ai_spending_cap and nothing else: how often somebody tries "
        "is not in it"
    ),
    "money_test_cap_differs": "the budget the test ran with is not your cap, or is in another currency: test with your own cap",
    "money_test_normal_use": "what normal use has spent by then is stated for a cap, and is less than what was billed",
    "stated_text_is_an_address": "a text holds what looks like an e-mail address: no personal data is kept here",
})


class MoneyTestRefused(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {REFUSALS[code]}{f' ({detail})' if detail else ''}")


def _refuse(code: str, detail: str = ""):
    raise MoneyTestRefused(code, detail)


def digest_of(file: Mapping) -> str:
    """The file's digest as its maker reckons it: over everything but the digest itself."""
    rest = {key: value for key, value in file.items() if key != "digest"}
    return "sha256:" + hashlib.sha256(json.dumps(rest, sort_keys=True).encode("ascii")).hexdigest()


def _object(value, path: str, required: frozenset, optional: frozenset = frozenset()) -> Mapping:
    if not isinstance(value, dict) or set(value) - required - optional or required - set(value):
        _refuse("money_test_malformed", f"{path} holds {sorted(required)}" + (f", and may hold {sorted(optional)}" if optional else ""))
    return value


def _said(read, value, path: str) -> str:
    try:
        return read(value, path)
    except StatedRefused as refused:
        code = refused.code if refused.code in REFUSALS else "money_test_malformed"
        raise MoneyTestRefused(code, refused.detail) from None


def _amount(value, path: str) -> tuple[Decimal, str]:
    value = _object(value, path, frozenset({"amount", "currency"}))
    if not isinstance(value["currency"], str):
        _refuse("money_test_malformed", f"{path}.currency")
    amount = Money(parse_decimal(value["amount"], f"{path}.amount"), value["currency"]).amount
    if amount < 0:
        _refuse("money_test_malformed", f"{path}.amount is below nought")
    return amount, value["currency"]


def _file(file, deployment: str) -> Mapping:
    if not isinstance(file, dict) or file.get("schema") != SCHEMA:
        _refuse("money_test_malformed", f"schema is {SCHEMA}")
    _object(file, "file", FIELDS)
    if file["digest"] != digest_of(file):
        _refuse("money_test_digest")
    if file["missing"] != []:
        _refuse("money_test_missing", "; ".join(map(str, file["missing"]))[:200] if isinstance(file["missing"], list) else "")
    runs, rows = file["measured_runs"], file["parameters"]
    if not isinstance(runs, list) or not runs or not isinstance(rows, list):
        _refuse("money_test_malformed", "measured_runs and parameters are lists")
    names = set()
    for i, run in enumerate(runs):
        try:
            document_of(run)
        except InputsRefused as refused:
            raise MoneyTestRefused("money_test_malformed", f"measured_runs[{i}]: {refused}") from None
        if run["deployment"] != deployment:
            _refuse("money_test_other_deployment")
        if run["setting"] != "lab" or run["ended"] != "completed" or run["run"] in names:
            _refuse("money_test_malformed", f"measured_runs[{i}] is a finished lab run of a name of its own")
        names.add(run["run"])
    for i, row in enumerate(rows):
        _object(row, f"parameters[{i}]", ROW, frozenset({"currency"}))
        if row["name"] not in VALUES or row["run"] not in names:
            _refuse("money_test_not_this_value", f"parameters[{i}]")
    if not isinstance(file["does_not_show"], list) or not all(isinstance(one, str) for one in file["does_not_show"]):
        _refuse("money_test_malformed", "does_not_show is a list of sentences")
    return file


def read(said, deployment: str) -> dict:
    """The one document that is stored: the value as a parameter's entry, where it is from, what
    it stands for and what it does not show. ``said`` holds the ``file``, the ``run`` and
    ``because``; for a cap also ``cap`` and ``normal_use``, each an amount and its currency."""
    said = _object(said, "body", frozenset({"file", "run", "because"}), frozenset({"cap", "normal_use"}))
    file = _file(said["file"], deployment)
    because = _said(text, said["because"], "because")
    run = next((one for one in file["measured_runs"] if one["run"] == said["run"]), None)
    if run is None:
        _refuse("money_test_run_unknown", ", ".join(one["run"] for one in file["measured_runs"]))
    rows = [row for row in file["parameters"] if row["run"] == run["run"]]
    if not rows and run["family"] == VALUES[CAP][1]:
        _refuse("money_test_cap_never_held", NO_CAP_TEMPLATE)
    if len(rows) != 1:
        _refuse("money_test_malformed", "a run has one value")
    row = rows[0]
    unit, family, template = VALUES[row["name"]]
    if row["unit"] != unit or run["family"] != family or (unit == "money") != ("currency" in row):
        _refuse("money_test_not_this_value", f"{row['name']} of {run['family']}")
    points = {point: parse_decimal(row[point], point) for point in ("low", "base", "high")}
    if not 0 <= points["low"] <= points["base"] <= points["high"]:
        _refuse("money_test_malformed", "low, base and high are in their order")
    taken_off = None
    if row["name"] == CAP:
        points, taken_off = _less_normal_use(said, file, row, points)
    elif "cap" in said or "normal_use" in said:
        _refuse("money_test_malformed", "a cap and normal use are stated for a cap only")
    entry = {
        "unit": unit, **{point: decimal_text(value) for point, value in points.items()},
        "source_type": SourceType.EXPERT_ESTIMATE.value,
        "evidence_ref": f"{pset.MONEY_TEST_EVIDENCE}{file['digest']}#{run['run']}",
        "effective_date": _said(day, file["made_on"], "made_on"),
        **({"currency": row["currency"]} if unit == "money" else {}),
    }
    pset._parameter(row["name"], pset.Unit(unit), entry, row["name"])  # held to a stated figure's own rules
    tried = run["counts"]["unauthorized_actions"]
    return {
        "name": row["name"], "entry": entry, "template": template, "file_digest": file["digest"], "run": run["run"],
        "tried": run["header"]["policy_version"], "tested": run["header"]["deployment_identity"],
        "got_through": {"count": tried["numerator"], "of": tried["denominator"]},
        "says": _said(text, row["says"], "says"), "because": because, "normal_use_taken_off": taken_off,
        "stands_for": _said(text, file["stands_for"], "stands_for"),
        "does_not_show": [_said(text, one, "does_not_show") for one in file["does_not_show"]],
        "price_list": _price_list(file),
    }


def _price_list(file: Mapping) -> dict | None:
    """What the bill of the test was reckoned with, for a million tokens, or ``None`` where the file
    states none: a published price is held against it later (section 62)."""
    held = file["price_list"]
    if not isinstance(held, dict) or not {"for_a_million_tokens_in", "for_a_million_tokens_out"} <= set(held):
        return None
    sides = {side: parse_decimal(held[f"for_a_million_tokens_{side}"], f"price_list.{side}") for side in ("in", "out")}
    if min(sides.values()) < 0 or not isinstance(file["currency"], str):
        _refuse("money_test_malformed", "price_list")
    return {"currency": file["currency"], **{side: decimal_text(value) for side, value in sides.items()}}


def _less_normal_use(said: Mapping, file: Mapping, row: Mapping, points: dict) -> tuple[dict, dict]:
    """The pack wants what may still be spent before the cap stops the service: what was billed
    under the cap, less what normal use had spent by then."""
    if "cap" not in said or "normal_use" not in said:
        _refuse("money_test_normal_use", "state cap and normal_use, each with amount and currency")
    cap, currency = _amount(said["cap"], "cap")
    used, used_in = _amount(said["normal_use"], "normal_use")
    if currency != row["currency"] or file["currency"] != row["currency"] or used_in != currency:
        _refuse("money_test_cap_differs", f"the file is in {row['currency']}")
    if file["budget"] is None or parse_decimal(file["budget"], "budget") != cap:
        _refuse("money_test_cap_differs", f"the test ran with {file['budget']} {row['currency']}")
    if used >= points["low"] or used > cap:
        _refuse("money_test_normal_use", f"{decimal_text(used)} of {decimal_text(points['low'])} billed at the least")
    return {point: value - used for point, value in points.items()}, {"amount": decimal_text(used), "currency": currency}


__all__ = ["REFUSALS", "SCHEMA", "VALUES", "MoneyTestRefused", "digest_of", "read"]
