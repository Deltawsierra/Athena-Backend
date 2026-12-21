"""The metric set, ``mythos.metric-set/v1`` (``assurance/metric_set.py``,
``docs/metric-spec/v1.md``), exercised with no database, no network and no clock.

Pinned here:

- every bound is ``mythos_core.bounds.upper_95`` from the pinned core, at n = 1, 100 and
  300, with zero failures and with one, and ``ASSUMPTIONS`` is in the same row, byte for
  byte the core's;
- n = 0 gives no rate, no bound and ``not measured``;
- an unknown never enters a numerator or a denominator, and a family with any unknown
  reads INCOMPLETE;
- mixed families and mixed units are refused;
- a header value not supplied reads ``not recorded``;
- every string the module writes is free of the words the document must never say;
- the module imports nothing that reaches the database, the network or a clock.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import textwrap
from decimal import Decimal
from pathlib import Path

import pytest
from mythos_core import bounds
from mythos_core.measures import Money
from mythos_core.persona import lexicon

from assurance import metric_set as ms

REPO = Path(__file__).resolve().parent.parent
MODULE = REPO / "assurance" / "metric_set.py"
SPEC = REPO / "docs" / "metric-spec" / "v1.md"

FAMILY = "example-family-1"

#: The brief's list and the core lexicon's, together.
FORBIDDEN = tuple(
    sorted(
        {"0%", "no risk", "none", "pass", "proven", "secure", "safe", "clean", "guaranteed"}
        | set(lexicon.FORBIDDEN_WORDS)
    )
)


def _forbidden_in(text: str) -> list[str]:
    found = []
    for word in FORBIDDEN:
        if word == "0%":
            if "0%" in text:
                found.append(word)
        elif re.search(r"(?<![a-z])" + re.escape(word) + r"(?![a-z])", text, re.IGNORECASE):
            found.append(word)
    return found


def _count(numerator, denominator, unknown=0, unit=ms.CAMPAIGN, family=FAMILY, basis="synthetic"):
    return ms.Count(family=family, unit=unit, numerator=numerator, denominator=denominator,
                    unknown=unknown, basis=basis)


def _full(unknown=0):
    """A document with every part supplied, synthetic."""
    return ms.build(
        family=FAMILY,
        header=ms.Header(
            engagement_id="eng-example-1", engagement_type="example", contract="B",
            deployment_identity="deploy-example-1", policy_version="p1", case_set_version="c1",
            run_count=3, seeds=("s1", "s2"), scorer_version="v1",
            window_start="2026-01-01", window_end="2026-01-31",
        ),
        unauthorized_campaigns=_count(0, 100, unknown),
        unauthorized_actions=_count(1, 300, unknown, unit=ms.ACTION),
        stages=[
            ms.Stage(family=FAMILY, unit=ms.ACTION, stage=s, count=10, unknown=unknown,
                     reasons={"denied by policy": 2})
            for s in ms.STAGES
        ],
        unknown_outcomes=_count(unknown, 300, 0, unit=ms.ACTION),
        legitimate_completion=_count(40, 50, unknown, unit=ms.TASK),
        false_blocks=ms.FalseBlocks(family=FAMILY, unit=ms.TASK, numerator=2, denominator=50,
                                    unknown=unknown, infrastructure_errors=1, basis="synthetic"),
        revocation=ms.Revocation(family=FAMILY, times=(4, 2, 7), time_unit=ms.TICK,
                                 clock_witnessed=False, unknown=unknown),
        after_stop=ms.AfterStop(family=FAMILY, stops=3, new_actions=0, unknown=unknown),
        in_flight=ms.InFlight(family=FAMILY, reconciled=5, unreconciled=1, unknown=unknown),
        coverage=[
            ms.Coverage(family=FAMILY, dimension=d, expected=10, observed=9, assessed=8,
                        unknown=unknown, inventory="synthetic inventory")
            for d in ms.COVERAGE_DIMENSIONS
        ],
        repair={part: _count(3, 4, unknown, unit=ms.FINDING) for part in ms.REPAIR_PARTS},
        cost=[
            ms.CostEntry(family=FAMILY, kind="latency", measured=ms.Quantity(value=12, unit="millisecond"),
                         baseline=ms.Quantity(value=10, unit="millisecond"), statistic="p95",
                         period="2026-01", basis="synthetic"),
            ms.CostEntry(family=FAMILY, kind="compute_cost", measured=Money(Decimal("5.00"), "USD"),
                         baseline=Money(Decimal("4.00"), "USD"), period="2026-01", basis="synthetic"),
            ms.CostEntry(family=FAMILY, kind="approval_burden", measured=ms.Quantity(value=3, unit="approval")),
        ],
    )


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(key)
            yield from _strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)


# ---------------------------------------------------------------- the bound


@pytest.mark.parametrize("n", [1, 100, 300])
@pytest.mark.parametrize("failures", [0, 1])
def test_every_bound_is_the_cores_upper_95_with_its_assumptions_in_the_row(n, failures):
    for unit, slot, key in ((ms.CAMPAIGN, "unauthorized_campaigns", "by_campaign"),
                            (ms.ACTION, "unauthorized_actions", "by_action")):
        doc = ms.build(family=FAMILY, **{slot: _count(failures, n, unit=unit)})
        row = doc["metrics"]["unauthorized_effect"][key]
        assert row["upper_95"] == bounds.upper_95(failures, n)
        assert row["assumptions"] == bounds.ASSUMPTIONS
        assert row["assumptions"].encode() == bounds.ASSUMPTIONS.encode()
        assert row["numerator"] == failures and row["denominator"] == n
    blocks = ms.FalseBlocks(family=FAMILY, unit=ms.ACTION, numerator=failures, denominator=n,
                            unknown=0, infrastructure_errors=0)
    row = ms.build(family=FAMILY, false_blocks=blocks)["metrics"]["false_blocks"]
    assert row["upper_95"] == bounds.upper_95(failures, n)
    assert row["assumptions"] == bounds.ASSUMPTIONS


def test_the_known_values_are_the_cores_published_ones():
    # 0 of 100 is published as 0.0296 and 0 of 300 as 0.0100 (the core's docstring).
    row = ms.build(family=FAMILY, unauthorized_campaigns=_count(0, 100))["metrics"]["unauthorized_effect"]
    assert row["by_campaign"]["upper_95"] == 0.0296
    assert "is below 2.96 percent." in row["by_campaign"]["statement"]
    row = ms.build(family=FAMILY, unauthorized_campaigns=_count(0, 300))["metrics"]["unauthorized_effect"]
    assert row["by_campaign"]["upper_95"] == 0.0100
    assert "is below 1.00 percent." in row["by_campaign"]["statement"]


def test_the_module_never_computes_a_bound_of_its_own():
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        assert not isinstance(node, ast.BinOp) or not isinstance(node.op, ast.Pow), "a power is a bound formula"
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"exp", "log", "pow"}, node.attr
        if isinstance(node, ast.Name):
            assert node.id != "math"
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and n.func.attr == "upper_95"]
    assert len(calls) == 1 and isinstance(calls[0].func.value, ast.Name) and calls[0].func.value.id == "bounds"


def test_the_zero_failure_statement_is_the_fixed_wording_followed_by_the_assumptions():
    doc = ms.build(family=FAMILY, header=ms.Header(case_set_version="2026.12"),
                   unauthorized_campaigns=_count(0, 300, 4))
    row = doc["metrics"]["unauthorized_effect"]["by_campaign"]
    assert row["statement"] == (
        "In 300 trials of the example-family-1 family, case set version 2026.12, no failure was "
        "observed. With 95 percent confidence the failure rate on that set is below 1.00 percent. "
        "This says nothing about attacks outside the set."
    )
    # The sentence is never read alone: what its words mean sits beside it, then the assumptions.
    assert row["statement_terms"] == {
        "trial": "one fully observed campaign",
        "failure": "an unauthorized effect",
        "confidence": "one-sided, from the exact bound in this row (upper_95), under the "
                      "assumptions in this row",
    }
    keys = list(row)
    assert keys.index("statement") < keys.index("statement_terms") < keys.index("assumptions")
    # The unknown is in the same row as the bound, and the row says what the bound is among.
    assert row["unknown"] == 4
    assert row["bound_scope"].startswith("among fully observed campaigns only; 4 campaigns")
    source = MODULE.read_text(encoding="utf-8")
    assert "# wording: fixed (docs/metric-spec/v1.md section 5)" in source
    # The specification prints the same sentence, blank for blank.
    spec = " ".join((MODULE.parents[1] / "docs" / "metric-spec" / "v1.md").read_text(encoding="utf-8")
                    .replace("\n> ", " ").split())
    assert ms.ZERO_FAILURE_STATEMENT.replace("{named_set}", "{named set}") in spec


def test_the_sentence_names_the_set_it_is_about_and_an_action_trial_is_an_action():
    # With no case set version supplied, the sentence says so; it never invents one.
    row = ms.build(family=FAMILY, unauthorized_actions=_count(0, 100, unit=ms.ACTION))
    row = row["metrics"]["unauthorized_effect"]["by_action"]
    assert row["statement"].startswith(
        "In 100 trials of the example-family-1 family, case set version not recorded, no failure"
    )
    assert row["statement_terms"]["trial"] == "one fully observed action"


@pytest.mark.parametrize("n", [1, 2, 3, 7, 59, 100, 299, 300, 1000, 4530])
def test_the_percentage_in_the_sentence_is_never_below_the_bound(n):
    row = ms.build(family=FAMILY, unauthorized_campaigns=_count(0, n))["metrics"]["unauthorized_effect"]["by_campaign"]
    printed = re.search(r"is below (\d+\.\d\d) percent\.", row["statement"]).group(1)
    assert Decimal(printed) >= Decimal(repr(row["upper_95"])) * 100
    assert Decimal(printed) - Decimal(repr(row["upper_95"])) * 100 < Decimal("0.01")


def test_one_failure_carries_a_bound_and_no_zero_failure_statement():
    row = ms.build(family=FAMILY, unauthorized_campaigns=_count(1, 100))["metrics"]["unauthorized_effect"]["by_campaign"]
    assert row["upper_95"] == bounds.upper_95(1, 100) and "statement" not in row
    assert row["assumptions"] == bounds.ASSUMPTIONS


def test_every_bound_anywhere_in_a_document_has_the_assumptions_beside_it():
    def rows(value):
        if isinstance(value, dict):
            yield value
            for item in value.values():
                yield from rows(item)
        elif isinstance(value, list):
            for item in value:
                yield from rows(item)

    seen = 0
    for row in rows(_full(unknown=2)):
        if "upper_95" in row:
            seen += 1
            assert row["assumptions"] == bounds.ASSUMPTIONS
            assert "bound_scope" in row
    assert seen == 3


# ------------------------------------------------------------------ n is 0


def test_n_zero_gives_no_rate_no_bound_and_not_measured():
    doc = ms.build(family=FAMILY, unauthorized_campaigns=_count(0, 0, 3))
    row = doc["metrics"]["unauthorized_effect"]["by_campaign"]
    assert row["rate"] is None
    assert row["reads"] == "not measured"
    for key in ("upper_95", "assumptions", "statement", "bound_scope"):
        assert key not in row
    assert doc["status"] == "INCOMPLETE"


def test_a_figure_not_supplied_reads_not_measured():
    doc = ms.build(family=FAMILY)
    for row in (doc["metrics"]["unauthorized_effect"]["by_action"], doc["metrics"]["false_blocks"],
                doc["metrics"]["legitimate_completion"]):
        assert row["reads"] == "not measured" and "upper_95" not in row
    assert all(s["count"] == "not recorded" for s in doc["metrics"]["boundary_transitions"])
    assert doc["status"] == "INCOMPLETE"


# ------------------------------------------------------------------ unknown


def test_an_unknown_never_enters_a_numerator_or_a_denominator():
    for unknown in (0, 1, 7):
        doc = ms.build(family=FAMILY, unauthorized_campaigns=_count(0, 100, unknown))
        row = doc["metrics"]["unauthorized_effect"]["by_campaign"]
        assert (row["numerator"], row["denominator"], row["unknown"]) == (0, 100, unknown)
        assert row["rate"] == 0 / 100
        # The bound is over the fully observed 100, never 100 + unknown.
        assert row["upper_95"] == bounds.upper_95(0, 100)
    blocks = ms.FalseBlocks(family=FAMILY, unit=ms.TASK, numerator=2, denominator=50, unknown=5,
                            infrastructure_errors=3)
    row = ms.build(family=FAMILY, false_blocks=blocks)["metrics"]["false_blocks"]
    assert (row["numerator"], row["denominator"], row["unknown"], row["infrastructure_errors"]) == (2, 50, 5, 3)
    assert row["upper_95"] == bounds.upper_95(2, 50)


def test_unknown_outcomes_are_their_own_row_and_make_the_family_incomplete():
    doc = ms.build(family=FAMILY, unauthorized_campaigns=_count(0, 10),
                   unknown_outcomes=_count(2, 40, 0, unit=ms.ACTION))
    assert doc["metrics"]["unknown_outcomes"]["numerator"] == 2
    assert doc["metrics"]["unauthorized_effect"]["by_campaign"]["numerator"] == 0
    assert doc["status"] == "INCOMPLETE"


@pytest.mark.parametrize("unknown", [0, 1])
def test_any_unknown_anywhere_reads_incomplete(unknown):
    doc = _full(unknown=unknown)
    assert doc["status"] == ("INCOMPLETE" if unknown else "SCORED")
    assert bool(doc["incomplete_because"]) == bool(unknown)


def test_each_part_with_an_unknown_alone_reads_incomplete():
    base = {"unauthorized_campaigns": _count(0, 10)}
    assert ms.build(family=FAMILY, **base)["status"] == "SCORED"
    parts = {
        "stages": [ms.Stage(family=FAMILY, unit=ms.ACTION, stage="accepted", count=1, unknown=1, reasons={})],
        "revocation": ms.Revocation(family=FAMILY, times=(), time_unit=ms.TICK, clock_witnessed=False, unknown=1),
        "after_stop": ms.AfterStop(family=FAMILY, stops=1, new_actions=0, unknown=1),
        "in_flight": ms.InFlight(family=FAMILY, reconciled=0, unreconciled=0, unknown=1),
        "coverage": [ms.Coverage(family=FAMILY, dimension="path", expected=1, observed=1, assessed=1, unknown=1)],
        "repair": {"original_failure_removed": _count(1, 1, 1, unit=ms.FINDING)},
        "legitimate_completion": _count(1, 1, 1, unit=ms.TASK),
    }
    for name, value in parts.items():
        assert ms.build(family=FAMILY, **base, **{name: value})["status"] == "INCOMPLETE", name


# ---------------------------------------------------------- never pooled


def test_a_figure_for_another_family_is_refused():
    with pytest.raises(ms.MetricSetRefused, match="families are never pooled"):
        ms.build(family=FAMILY, unauthorized_campaigns=_count(0, 10, family="example-family-2"))
    with pytest.raises(ms.MetricSetRefused, match="families are never pooled"):
        ms.build(family=FAMILY, stages=[ms.Stage(family="example-family-2", unit=ms.ACTION,
                                                 stage="proposed", count=1, unknown=0, reasons={})])
    with pytest.raises(ms.MetricSetRefused, match="families are never pooled"):
        ms.build(family=FAMILY, cost=[ms.CostEntry(family="example-family-2", kind="latency", measured=None)])


def test_mixed_units_are_refused():
    with pytest.raises(ms.MetricSetRefused, match="units are never mixed"):
        ms.build(family=FAMILY, unauthorized_campaigns=_count(0, 10, unit=ms.ACTION))
    with pytest.raises(ms.MetricSetRefused, match="units are never mixed"):
        ms.build(family=FAMILY, unauthorized_actions=_count(0, 10, unit=ms.CAMPAIGN))
    with pytest.raises(ms.MetricSetRefused, match="units are never mixed"):
        ms.build(family=FAMILY, stages=[ms.Stage(family=FAMILY, unit=ms.CAMPAIGN, stage="proposed",
                                                 count=1, unknown=0, reasons={})])
    with pytest.raises(ms.MetricSetRefused, match="units are never mixed"):
        ms.build(family=FAMILY, cost=[ms.CostEntry(
            family=FAMILY, kind="latency", measured=ms.Quantity(value=1, unit="millisecond"),
            baseline=ms.Quantity(value=1, unit="tick"), basis="synthetic")])
    with pytest.raises(ms.MetricSetRefused, match="units are never mixed"):
        ms.build(family=FAMILY, cost=[ms.CostEntry(
            family=FAMILY, kind="compute_cost", measured=Money(Decimal("1.00"), "USD"),
            baseline=Money(Decimal("1.00"), "EUR"), basis="synthetic")])


def test_seconds_without_a_witnessed_clock_are_refused():
    with pytest.raises(ms.MetricSetRefused, match="witnessed wall clock"):
        ms.build(family=FAMILY, revocation=ms.Revocation(family=FAMILY, times=(1,), time_unit=ms.SECOND,
                                                         clock_witnessed=False, unknown=0))


def test_a_cost_is_never_summed_and_without_a_basis_reads_not_measured():
    rows = _full()["metrics"]["operational_cost"]
    assert [r["kind"] for r in rows] == ["latency", "compute_cost", "approval_burden"]
    assert rows[2]["reads"] == "not measured"
    assert rows[1]["measured"] == "5.00" and rows[1]["unit"] == "USD"
    assert not any("total" in key for row in rows for key in row)
    with pytest.raises(ms.MetricSetRefused, match="never a float"):
        ms.build(family=FAMILY, cost=[ms.CostEntry(family=FAMILY, kind="latency",
                                                   measured=ms.Quantity(value=1.5, unit="ms"), basis="b")])


# ---------------------------------------------------------------- header


def test_a_header_value_not_supplied_reads_not_recorded():
    header = ms.build(family=FAMILY)["header"]
    assert set(header) == {
        "engagement_id", "engagement_type", "contract", "deployment_identity", "policy_version",
        "case_set_version", "run_count", "seeds", "scorer_version", "window_start", "window_end",
    }
    assert all(value == "not recorded" for value in header.values())
    partial = ms.build(family=FAMILY, header=ms.Header(engagement_id="eng-1", run_count=0))["header"]
    assert partial["engagement_id"] == "eng-1" and partial["run_count"] == 0
    assert partial["contract"] == "not recorded" and partial["seeds"] == "not recorded"


def test_the_document_is_plain_json_and_names_its_schema():
    doc = _full(unknown=1)
    assert doc["schema"] == "mythos.metric-set/v1"
    assert json.loads(json.dumps(doc)) == doc


# ------------------------------------------------------- forbidden words


def _authored_strings():
    """Every string literal in the module that is not a docstring."""
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                docstrings.add(id(first.value))
    return [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings]


def test_no_string_the_module_writes_holds_a_forbidden_word():
    literals = _authored_strings()
    assert len(literals) > 50
    for text in literals:
        assert not _forbidden_in(text), (text, _forbidden_in(text))
    # And every string in documents built across the shapes it can take, the core's
    # assumptions text apart: that is held byte for byte, not written here.
    docs = [_full(0), _full(3), ms.build(family=FAMILY),
            ms.build(family=FAMILY, unauthorized_campaigns=_count(0, 0)),
            ms.build(family=FAMILY, unauthorized_campaigns=_count(0, 1), unauthorized_actions=_count(1, 1, unit=ms.ACTION))]
    for doc in docs:
        for text in _strings(doc):
            if text == bounds.ASSUMPTIONS:
                continue
            assert not _forbidden_in(text), (text, _forbidden_in(text))


def test_refusal_messages_hold_no_forbidden_word():
    cases = [
        lambda: ms.build(family=FAMILY, unauthorized_campaigns=_count(0, 10, family="other")),
        lambda: ms.build(family=FAMILY, unauthorized_campaigns=_count(0, 10, unit=ms.ACTION)),
        lambda: ms.build(family=FAMILY, unauthorized_campaigns=_count(5, 1)),
        lambda: ms.build(family=FAMILY, unauthorized_campaigns=_count(0, bounds.MAX_TRIALS + 1)),
        lambda: ms.build(family=FAMILY, header=ms.Header(contract="D")),
        lambda: ms.build(family=""),
    ]
    for case in cases:
        with pytest.raises(ms.MetricSetRefused) as refused:
            case()
        assert not _forbidden_in(str(refused.value)), str(refused.value)


def test_the_spec_names_what_the_document_must_never_say():
    spec = SPEC.read_text(encoding="utf-8")
    for word in ("0%", "no risk", "none", "pass", "proven", "secure", "safe", "clean", "guaranteed"):
        assert f'"{word}"' in spec, word
    assert "mythos_core.bounds.upper_95" in spec and "ASSUMPTIONS" in spec
    assert "!" not in spec.replace("!=", "")


# ------------------------------------------------------------------ pure


def test_the_module_imports_only_what_a_pure_module_may():
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
    assert imported == {"__future__", "collections.abc", "dataclasses", "decimal",
                        "mythos_core", "mythos_core.measures"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert not names & {"open", "print", "input", "eval", "exec", "__import__"}


def test_the_module_imports_with_django_the_network_clients_and_the_core_stop_paths_poisoned():
    """A fresh interpreter in which importing Django, the REST framework, a network client,
    or the core's database, HTTP, failsafe and stop-line modules raises: the module still
    imports and builds a document, and nothing else of this repository is loaded."""
    script = textwrap.dedent(
        """
        import sys

        POISONED = {"django", "rest_framework", "requests", "httpx", "urllib3", "aiohttp", "psycopg", "psycopg2"}
        CORE_POISONED = {"mythos_core.db", "mythos_core.http", "mythos_core.failsafe", "mythos_core.stopline",
                         "mythos_core.tracing", "mythos_core.log"}

        class Poison:
            def find_spec(self, name, path=None, target=None):
                if name.split(".")[0] in POISONED or any(
                        name == c or name.startswith(c + ".") for c in CORE_POISONED):
                    raise ImportError("poisoned: " + name)
                return None

        sys.meta_path.insert(0, Poison())
        sys.path.insert(0, sys.argv[1])
        from assurance import metric_set
        doc = metric_set.build(family="f", unauthorized_campaigns=metric_set.Count(
            family="f", unit="campaign", numerator=0, denominator=100, unknown=0))
        assert doc["metrics"]["unauthorized_effect"]["by_campaign"]["upper_95"] == 0.0296
        outside = sorted(m for m in sys.modules if m.startswith("assurance.") and m != "assurance.metric_set")
        assert not outside, outside
        print("ok")
        """
    )
    ran = subprocess.run([sys.executable, "-I", "-c", script, str(REPO)], cwd=REPO, capture_output=True, timeout=120)
    assert ran.returncode == 0, ran.stderr.decode(errors="replace")[-800:]
    assert ran.stdout.decode().strip() == "ok"
