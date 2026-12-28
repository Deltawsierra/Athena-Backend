"""A deployment's economic-exposure report: a document a customer can be handed (the
owner's decision 12, 1 Nov 2026; ``docs/economics/spec-v1.md``, section 38).

Composed from what the read routes already serve, and only that: the scenario
versions, their reviews, and the report of one stored run (:func:`report.build_report`,
with its own ``integrity``). Rendered as HTML or PDF. It is READ-ONLY: it records,
recomputes, signs and verifies nothing, and asks no engine.

- **The selection rule** (the owner's choice of 22 Oct): the most recent APPROVED
  scenario version -- its latest review an approval that counts now
  (:func:`~assurance.economics.models.approval_standing`) -- with a completed exposure
  run whose stored rows verify. Its latest completed run is the one read; if that run's
  rows fail a check the version is passed over, never an older run of it shown. With
  none, the report says so and shows no figure. A draft figure is never shown.
- **Unmeasured is never green.** Every gap is named under "What is not measured", and
  a report with any gap reads ``AUDIT_INCOMPLETE`` (``mythos_core.status``).
- **Integrity in honest words.** The stored rows' ``integrity`` status, as the report
  states it; a receipt is "on record", and its signature is not re-verified here.
- **Every text is escaped**, in the HTML and in the PDF: a scenario's title is the
  customer's own text.
- **The deployment total** is the deployment's latest portfolio (E5, section 33) as
  :func:`portfolio.build_document` serves it to ``GET .../economics/portfolio/``:
  its figures, never recomputed or re-summed here. They are shown only where the
  portfolio itself may be totalled (its stored rows verify, it is not excluded from
  totals) and every scenario version it totals is this deployment's and approved;
  every version it does not total is named with the portfolio's reason, and one run it
  cannot vouch for makes the total read ``AUDIT_INCOMPLETE``.

- **Every figure says what kind it is** (AT-6, section 38.2): each figure of loss or
  exposure shown is held as a ``mythos_core.measures.Measure`` (:mod:`.exposure_measures`)
  -- its kind, its money, its period and the snapshot it rests on -- and the report
  states them under "What kind of figure each amount is". Every figure of a run or of
  the portfolio is a ``modeled_exposure``. An assumption is not a measure: it is an
  input as stated, listed with the assumptions as recorded, with no kind and no gap.
  The report adds no two figures: a total is the core's to make
  (:func:`.exposure_measures.total`), and the core refuses every sum of modelled
  exposures. No amount is changed by any of it.

Nothing here is on a stop path: it is reached only from its route in
:mod:`.report_api`, which imports it inside the view.
"""

from __future__ import annotations

import html
import io
import re
from decimal import Context

from mythos_core import status as core_status
from mythos_core.persona import lint as persona_lint

from . import exposure_measures as em
from . import report
from . import share_text
from .models import (
    SIMULATION_COMPLETED,
    FinancialScenario,
    RemediationOption,
    SimulationResult,
    approval_standing,
    input_authors,
    latest_review,
)

TITLE = "Economic exposure report"
TOLERANCE_HEADING = "The lines you accept"
SHAPES_HEADING = "How much rests on the shape of the tail"
FORECASTS_HEADING = "How earlier forecasts fared"
DECIDES = "Nothing. A line is what somebody accepts, set beside the result: no release, no claim and no stop reads it."
SELECTION_RULE = (
    "the most recent approved scenario version with a completed run whose integrity checks verify; a draft or "
    "unverified figure is never shown"
)
NONE_SELECTED = (
    "No approved scenario version of this deployment has a completed run whose integrity checks verify: no "
    "exposure figure is shown."
)
#: What the report says where every item it covers is measured.
COMPLETE = "complete for the items this report covers; read it with its limitations"
LINE_LABELS = {
    "gross_cash": "Gross exposure (cash, before insurance)",
    "retained_cash": "Net exposure (cash retained after insurance)",
    "market_value": "Market value (never added to cash)",
}
FIGURE_LABELS = (
    ("expected_annual_loss", "Expected annual loss (EAL)"),
    ("p10", "P10"),
    ("p50", "P50"),
    ("p90", "P90"),
    ("severe_plausible", "Severe but plausible"),
)
TOTAL_HEADING = "Deployment total"
EXPOSURE_HEADING = "Exposure"
RESIDUAL_HEADING = "Residual exposure after controls"
TOGETHER_HEADING = "Which costs rise together"
OCCURRENCE_HEADING = "How often each event comes"
EVIDENCE_HEADING = "Where the frequency comes from"
OVERSIGHT_HEADING = "How much the AI may do alone"
INSURANCE_HEADING = "What your policies pay, and what stays with you"
ASSUMPTIONS_HEADING = "Assumptions and their sources"
#: The section that states what kind of figure each amount is (section 38.2).
MEASURES_HEADING = "What kind of figure each amount is"
#: The report's JSON format (section 38.3), served beside the HTML and the PDF; named
#: as every format economics serves is (``mythos.economics.<thing>/v<n>``, as the run
#: report's and the ROI document's).
JSON_SCHEMA = "mythos.economics.exposure-report/v1"
#: Every key of the JSON document, in order.
JSON_FIELDS = ("schema", "deployment", "title", "status", "scenario", "input_digest", "rule", "period", "basis",
               "kinds", "measures", "assumptions", "not_measured", "tolerance", "tail_shapes",
               "earlier_forecasts", "together", "digest")
#: The keys of an assumption, as stated (the JSON document's ``assumptions.inputs``).
INPUT_FIELDS = ("name", "unit", "currency", "low", "base", "high", "source_type", "evidence_ref", "effective_date",
                "withheld")
#: What ``unknown`` means where a figure reads it.
UNKNOWN_MEANS = "a figure whose kind is not established: not one of the core's kinds, and never shown under one"
TOTAL_RULE = (
    "the deployment's latest portfolio (section 33), as GET .../economics/portfolio/ serves it: its own figures, "
    "never recomputed here; shown only where the portfolio may be totalled, its stored rows verify, and every "
    "scenario version it totals is this deployment's and approved"
)
#: The figures a portfolio serves for each line it totals, in order.
TOTAL_FIGURES = FIGURE_LABELS + (("expected_shortfall", "Expected shortfall"),)
NO_PORTFOLIO = (
    "no portfolio has been totalled for this deployment (POST .../economics/portfolio/simulate/ totals one)"
)
#: What the total reads where nothing about it is a gap.
TOTAL_COMPLETE = "the loss of every current scenario version of this deployment, each approved, each run vouched for"
#: The report's words for why a portfolio leaves a version out, by the portfolio's
#: code (``portfolio.EXCLUSIONS``): each meaning kept, in words the persona lint
#: (``mythos_core.persona.lint``) allows. The portfolio's own texts say "fail", which
#: the lint forbids; the report never prints them raw.
NOT_TOTALLED = {
    "superseded": "a later version of the same scenario supersedes it: the later version is the one totalled",
    "no_result": "no simulation result is recorded for it",
    "unverified": "the stored rows of its latest result do not verify under a check: none of its figures is evidence",
    "refused": "its latest run was refused: it has no figures",
    "no_card": "its latest result has no Validity Card: it is not graded",
    "unknown": "its latest result is graded Unknown: not for capital decisions",
    "stale": ("its latest result is stale: something it rests on changed since it ran; it is not totalled until a "
              "refresh of it stands"),
    "not_totalled": "the rule every total applies (report.may_be_totalled) refuses its latest result's report",
    "events_at_own_frequencies": ("its events come at frequencies of their own, or its owner states a level of "
                                  "oversight: the total does not yet hold such a scenario"),
    "yearly_policy_terms": ("its insurance is stated as policies, whose yearly terms are shared by every loss of the "
                            "year: the total does not yet share one policy across scenarios"),
    "no_annual_loss": ("its run states no frequency: a draw is one occurrence, not a simulated year, so it has no "
                       "annual loss to sum"),
    "inputs_changed": "its stored rows no longer give the inputs its latest result was run on",
    "currency_unnormalisable": "its amounts cannot be normalised into the reporting currency at the valuation date",
}


def _cited(block: int, cites: str, level: str, text: str) -> dict:
    return {"text": text, "cites": cites, "level": level, "block": block, "fallback": text}


#: What the report says of itself, whatever the rows hold. Each sentence cites a line of the
#: product's claims file and is checked against it when the report is built
#: (``claimsfile.said``); one the file does not hold up is replaced by its fallback. Every
#: fallback is the sentence itself today, so the report reads the same either way: a weaker
#: wording is a change to the report, and is agreed before it is written here. Those of one
#: block are printed together.
CITED = {
    "selection": _cited(1, "exposure.shows-approved-verified-only", "tested", SELECTION_RULE),
    "total": _cited(2, "exposure.total-is-the-portfolios", "tested", TOTAL_RULE),
    "residual": _cited(3, "exposure.residual-is-modelled", "tested",
                       "modelled: the scenario as the option would leave it, not a measurement of a control "
                       "in place, and never added to a total"),
    "receipt_binding": _cited(4, "exposure.checks-receipt-binding", "tested",
                              "its binding to the stored rows is among the integrity checks."),
    "receipt_signature": _cited(4, "exposure.receipt-signature-not-reverified", "built",
                                "Its signature is not re-verified by this report: verify it against the engine's "
                                "published economics-receipt keys"),
}


def _said() -> dict[str, str]:
    """What the report says for each sentence of :data:`CITED`, read once for the whole
    report and before any of it is laid out."""
    # Named here and not at load: nothing a stop loads reads a claims file.
    import claimsfile

    return claimsfile.said(CITED)


#: How a reason another part of economics wrote is reworded before the report prints
#: it: the one forbidden verb those reasons use, said in the report's own words.
_REWORDS = (
    (re.compile(r"\bfailing\b", re.IGNORECASE), "not verifying under"),
    (re.compile(r"\bfail\b", re.IGNORECASE), "do not verify under"),
)
#: What the report prints in place of a quoted reason it cannot say in allowed words.
UNSAYABLE = "its wording is outside this report's lexicon and is not quoted here; the economics routes serve it"


def _quoted(text) -> str:
    """A reason another part of economics wrote (a portfolio's, a run report's, a
    review's), in words the persona lint allows: reworded where :data:`_REWORDS`
    says how, its meaning kept; never printed raw with a word the lint forbids."""
    said = str(text)
    for pattern, words in _REWORDS:
        said = pattern.sub(words, said)
    return said if persona_lint.lint(said).ok else UNSAYABLE


def _approval(version: FinancialScenario) -> str | None:
    """Why ``version`` is not approved now, or ``None`` where its latest review is an
    approval that counts (the receipt gate's own rule, read whatever the gate's switch)."""
    return approval_standing(latest_review(version.pk), FinancialScenario.authors_of(version.pk),
                             input_authors(version.pk))


def _named(version: FinancialScenario) -> str:
    return f"scenario version “{version.title}” ({version.uuid})"


def read_version(version: FinancialScenario) -> tuple[dict | None, str | None]:
    """``(its latest completed run's report, None)`` where ``version`` is approved now and that
    run's stored rows verify, or ``(None, why not)``: the selection rule for one version."""
    why = _approval(version)
    if why is not None:
        return None, f"{_named(version)} is not approved: {_quoted(why)}"
    run = (SimulationResult.objects.exposure_runs()
           .filter(scenario=version, deployment=version.deployment_id, status=SIMULATION_COMPLETED)
           .order_by("-id").first())
    if run is None:
        return None, f"{_named(version)} is approved, but no completed run is recorded for it"
    built = report.build_report(run)
    integrity = built["integrity"]
    if not (report.verifies(built) and integrity["verified"] is True and built["residual_of"] is None
            and built["status"] == SIMULATION_COMPLETED):
        failed = ", ".join(integrity["failed"]) or "its digest"
        return None, (f"{_named(version)} is approved, but the stored rows of its latest completed run "
                      f"do not verify: integrity checks failed: {failed}")
    return built, None


def select(deployment) -> tuple[tuple[FinancialScenario, dict] | None, list[str]]:
    """``((version, its run's report), passed_over)`` under the selection rule, or
    ``(None, passed_over)``: ``passed_over`` says why each newer version is not shown."""
    passed_over = []
    for version in FinancialScenario.objects.filter(deployment=deployment).order_by("-id"):
        built, why = read_version(version)
        if built is not None:
            return (version, built), passed_over
        passed_over.append(why)
    return None, passed_over


def _beside(built: dict, gaps: list[str], held: list[em.Figure]) -> list[tuple[str, list[tuple[str, str]]]]:
    """The accepted lines beside the figures, the figure under two other shapes, and how
    earlier forecasts fared."""
    lines, shapes = built["tolerance"], built["tail_shapes"]
    code, run = built["currency"]["code"], em.scenario_run(built)
    rows = [("What a line decides", DECIDES)]
    if "not_reported" in lines:
        gaps.append(f"{TOLERANCE_HEADING}: not measured: {_quoted(lines['not_reported'])}")
    for line in lines.get("lines", []):
        rows.append((f"Line of {line['set_by']}, confirmed by {line['confirmed_by']}, from {line['from']}",
                     f"{line['verdict']}. {line['sentence']} Why this line: {_quoted(line['why'])}"))
        if line["verdict"] == "cannot be said":
            gaps.append(f"{TOLERANCE_HEADING}: not measured: {_quoted(line['reason'])}")
    if not lines.get("lines"):
        rows.append(("Lines", "no accepted line is in force for this scenario"))
    rows += [("Not counted", f"line {left['line']}: {left['why']}") for left in lines.get("not_counted", [])]
    tail = []
    if "not_reported" in shapes:
        gaps.append(f"{SHAPES_HEADING}: not measured: {_quoted(shapes['not_reported'])}")
        tail.append(("", shapes["not_reported"]))
    for line, name in LINE_LABELS.items():
        block = (shapes.get("lines") or {}).get(line)
        if block is None:
            continue
        for key, label in (("lighter", "with a lighter tail"), ("figure", "as reported"),
                           ("heavier", "with a heavier tail")):
            label = f"{name}, P{shapes['severe_percentile']}: {label}"
            _typed(run, SHAPES_HEADING, label, block[key], label, gaps, held)
            tail.append((label, f"{code} {block[key]}"))
        tail.append((f"{name}: what this says", block["sentence"]))
    return [(TOLERANCE_HEADING, rows), (SHAPES_HEADING, tail),
            (FORECASTS_HEADING, _fared(built["earlier_forecasts"], gaps))]


def _fared(part: dict, gaps: list[str]) -> list[tuple[str, str]]:
    """The short part on earlier forecasts, or that there are none yet; made-up ones say so
    in every line."""
    if "not_reported" in part:
        gaps.append(f"{FORECASTS_HEADING}: not measured: {_quoted(part['not_reported'])}")
        return [("", part["not_reported"])]
    if part["none"]:
        return [("", part["none"])]
    rows = []
    if part["not_verified"]:
        rows.append(("Not shown", f"{part['not_verified']} kept, whose stored row does not verify"))
    for origin in ("real", "made_up"):
        held = part[origin]
        if held is None:
            continue
        before = f"{held['statement']}. " if origin == "made_up" else ""
        name = "Made-up periods" if origin == "made_up" else "Forecasts"
        whole = held["over_all_periods"]
        rows.append((name, f"{before}{held['fixed']} fixed, {held['checked']} checked, {held['not_yet']} not yet"))
        rows.append((f"{name}: over all finished periods", before + (
            whole["statement"] or " ".join(mark["sentence"] for mark in whole["marks"]))))
        rows += [(f"{name}: {one['period']['from']} to {one['period']['to']}",
                  before + one["sentence"] + ("" if one["counts"] else " It is not counted over all periods."))
                 for one in held["latest"]]
    return rows


def _typed(run: em.ModelRun, section: str, label: str, value: str, named: str, gaps: list[str],
           held: list[em.Figure]) -> None:
    """One amount a model run states, held as a measure through the core; one the
    core will not hold is named as a gap, its kind still the model's."""
    figure = em.modeled(run, section, label, value)
    held.append(figure)
    if figure.measure is None:
        gaps.append(f"{named}: not held as a measure: {_quoted(figure.why)}")


def _lines(summary: dict, label: str, gaps: list[str], run: em.ModelRun, section: str,
           held: list[em.Figure]) -> list[tuple[str, str]]:
    """Each line's EAL, P10 to P90 and severe figure, each held as a measure, the
    line's kind stated above them, and every one not measured named."""
    rows, code = [], summary.get("currency") or ""
    severe = summary.get("severe_percentile")
    for line, name in LINE_LABELS.items():
        block = (summary.get("lines") or {}).get(line) or {"not_reported": "not reported"}
        if "p50" not in block:
            gaps.append(f"{label}{name}: not measured: {_quoted(block.get('not_reported'))}")
            continue
        rows.append((f"{name}: kind", em.MODELED))
        for key, figure in FIGURE_LABELS:
            figure = f"{figure} (P{severe})" if key == "severe_plausible" and severe else figure
            value = block.get(key)
            if value is None:
                gaps.append(f"{label}{name}, {figure}: not measured: "
                            f"{_quoted((block.get('not_reported') or {}).get(key, 'not reported'))}")
            else:
                _typed(run, section, f"{name}: {figure}", value, f"{label}{name}, {figure}", gaps, held)
            rows.append((f"{name}: {figure}", "not measured" if value is None else f"{code} {value}"))
    return rows


def run_figures(built: dict, section: str) -> tuple[list[em.Figure], list[str]]:
    """Every amount the report shows of one run, held as a measure or with the reason it is
    not, and the gaps it names: a run's own figures, for another document to show unchanged."""
    gaps: list[str] = []
    held: list[em.Figure] = []
    if built["banner"]:
        gaps.append(f"{built['banner']}: {_quoted(built['banner_reason'])}")
    _lines({**built["summary"], "currency": built["currency"]["code"]}, "", gaps, em.scenario_run(built), section, held)
    return held, gaps


def _residual(
    version: FinancialScenario, gaps: list[str], held: list[em.Figure], said: dict[str, str]
) -> list[tuple[str, str]]:
    option = RemediationOption.objects.filter(scenario=version).first()
    run = None if option is None else SimulationResult.objects.residual_runs().filter(
        scenario=version, remediation=option).order_by("-id").first()
    if run is None:
        gaps.append("Residual exposure after a remediation option: not measured: "
                    + ("no remediation option is recorded" if option is None else "its residual run is not recorded"))
        return []
    built = report.build_report(run)
    if not (report.verifies(built) and built["integrity"]["verified"] is True
            and built["status"] == SIMULATION_COMPLETED):
        gaps.append("Residual exposure after a remediation option: not measured: its residual run was refused, or "
                    "its stored rows do not verify (integrity checks failed: "
                    f"{', '.join(built['integrity']['failed']) or 'none; the run was refused'})")
        return []
    rows = [("Remediation option", option.title),
            ("What this is", said["residual"]),
            ("Residual run", f"{run.uuid}, recorded {built['simulation']['recorded_at']}")]
    if built["banner"]:
        gaps.append(f"Residual exposure: {built['banner']}: {_quoted(built['banner_reason'])}")
    summary = {**built["summary"], "currency": built["currency"]["code"]}
    return rows + _lines(summary, "Residual: ", gaps, em.scenario_run(built), RESIDUAL_HEADING, held)


# ------------------------------------------------------------------ the deployment total


def _portfolio_module():
    """``(the portfolio module, None)``, or ``(None, why)`` where it does not import: a
    portfolio fault leaves the total unmeasured and named, and the rest of the report
    served (the portfolio's routes sit in a guard of their own, section 33)."""
    try:
        from . import portfolio
    except Exception as error:  # noqa: BLE001 - any import fault of the portfolio is a named gap, never a 500
        return None, f"the portfolio could not be read ({type(error).__name__})"
    return portfolio, None


def _run(entry: dict) -> str:
    return f"“{entry.get('title')}” ({entry.get('scenario')}; run {entry.get('result')})"


def _total_integrity(served: dict, members: list[dict], excluded: list[dict], untrusted: bool) -> str:
    """The total's integrity line, in the portfolio's own words: its stored rows'
    checks, each run it totals that its re-check vouches for, and each it does not."""
    integrity = served["integrity"]
    checks = f"{len(integrity['checks'])} checks of the portfolio's stored rows ({', '.join(integrity['checks'])})"
    head = (f"integrity checks verified: {checks}, none failed" if integrity["verified"]
            else f"integrity checks failed: {', '.join(integrity['failed'])}")
    if untrusted:
        return f"{head}; no run is vouched for: the portfolio's stored inputs no longer give their digest"
    failing = {entry.get("scenario"): entry.get("reason") for entry in integrity.get("scenarios_failed") or []}
    verified = [_run(m) for m in members if m.get("scenario") not in failing]
    unverified = [f"{_run(m)}: {_quoted(failing[m.get('scenario')])}" for m in members
                  if m.get("scenario") in failing]
    unverified += [f"{_run(e)}: {NOT_TOTALLED['unverified']}" for e in excluded if e.get("code") == "unverified"]
    return (f"{head}; runs verified: {'; '.join(verified) or 'none'}; runs not verified: "
            f"{'; '.join(unverified) or 'none'}")


def _own_sum(name: str, line: str, members: list[dict], run: em.ModelRun) -> list[tuple[str, str]]:
    """Whether the total could be a sum of the scenarios' own figures: the core is
    asked (:func:`.exposure_measures.total`), and it refuses. Nothing is added here."""
    own = [((member.get("own") or {}).get(line) or {}).get("expected_annual_loss") for member in members]
    if len(own) < 2 or any(value is None for value in own):
        return []
    code = em.why_not_added([em.modeled(run, TOTAL_HEADING, f"{name}, alone", value) for value in own])
    return [(f"{name}, total: a sum of the scenarios' own figures",
             f"never made: mythos_core.measures refuses it ({code}); the total is the portfolio's joint run, as served"
             if code else f"never made: {em.NOT_SUMMED}; the total is the portfolio's joint run, as served")]


def _total(deployment, gaps: list[str], typed: list[em.Figure], said: dict[str, str]) -> list[tuple[str, str]]:
    """The deployment total: the latest portfolio's own figures, as its route serves
    them, each held as a measure and never recomputed, or why none is shown. Every
    gap of the total is named, prefixed, in ``gaps``."""
    rows: list[tuple[str, str]] = [("Rule", said["total"])]
    own: list[str] = []
    module, why = _portfolio_module()
    row = None if module is None else module.latest(deployment)
    if why is not None:
        own.append(f"not measured: {why}")
    elif row is None:
        own.append(f"not measured: {NO_PORTFOLIO}")
    else:
        served = module.build_document(row)
        held = served["portfolio"]
        scenarios = served["scenarios"]
        untrusted = "not_reported" in scenarios
        members = [] if untrusted else list(scenarios["included"])
        excluded = [] if untrusted else list(scenarios["excluded"])
        rows += [
            ("Portfolio", f"{held['uuid']}; recorded {held['recorded_at']}; seed {held['seed']}; {held['draws']} draws; "
                          f"reporting currency {held['reporting_currency']}; valuation date {held['valuation_date']}"),
            ("Reads as", served["reads_as"]),
            ("Grade", ((served["grade"] or {}).get("grade") or "not graded")),
        ]
        if served["banner"]:
            own.append(f"{served['banner']}: {_quoted(served['banner_reason'])}")
        if untrusted:
            own.append(f"the portfolio's scenarios: {_quoted(scenarios['not_reported'])}")
        # What the portfolio totals must be this deployment's approved scenario versions:
        # read, never re-selected. One that is not withholds the figures.
        versions = {str(v.uuid): v for v in FinancialScenario.objects.filter(deployment=deployment).order_by("id")}
        blockers = []
        for member in members:
            version = versions.get(member.get("scenario"))
            if version is None:
                blockers.append(f"“{member.get('title')}” ({member.get('scenario')}) is totalled, but it is not a "
                                "scenario version of this deployment")
                continue
            refused = _approval(version)
            if refused is not None:
                blockers.append(f"{_named(version)} is totalled, but it is not approved: {_quoted(refused)}")
        own.extend(blockers)
        rows.extend(("Totalled", f"{_run(m)}; graded {m.get('graded')}") for m in members)
        for entry in excluded:
            code, reason = entry.get("code"), entry.get("reason")
            named = (f"“{entry.get('title')}” ({entry.get('scenario')}): {code}: "
                     f"{NOT_TOTALLED.get(code) or _quoted(entry.get('meaning'))}")
            if reason and reason != entry.get("meaning"):
                named += f" ({_quoted(reason)})"
            rows.append(("Not totalled", named))
            own.append(f"not totalled: {named}")
        if not untrusted:
            listed = {m.get("scenario") for m in members} | {e.get("scenario") for e in excluded}
            own.extend(f"{_named(v)} is named nowhere in the portfolio: it was recorded after the portfolio was "
                       "totalled" for sid, v in versions.items() if sid not in listed)
        integrity = _total_integrity(served, members, excluded, untrusted)
        summary = served["summary"]
        shown = (served["integrity"]["verified"] is True and served["status"] == SIMULATION_COMPLETED
                 and served["excluded_from_totals"] is False and not blockers and "lines" in summary)
        if shown:
            code, severe = served["currency"]["code"], summary.get("severe_percentile")
            joint = em.portfolio_run(served)
            for line, block in summary["lines"].items():
                name = f"{LINE_LABELS.get(line, line)}, total"
                rows.append((f"{name}: kind", em.MODELED))
                for key, figure in TOTAL_FIGURES:
                    figure = f"{figure} (P{severe})" if key == "severe_plausible" and severe else figure
                    value = block.get(key)
                    if value is None:
                        own.append(f"{name}, {figure}: not measured: "
                                   f"{_quoted((block.get('not_reported') or {}).get(key, 'not reported'))}")
                    else:
                        _typed(joint, TOTAL_HEADING, f"{name}: {figure}", value, f"{name}, {figure}", own, typed)
                    rows.append((f"{name}: {figure}", "not measured" if value is None else f"{code} {value}"))
                rows.extend(_own_sum(LINE_LABELS.get(line, line), line, members, joint))
                rows.append((f"{name}: integrity", integrity))
            rows.append((LINE_LABELS["market_value"], "not totalled"))
        else:
            rows += [("Totals", "not shown: named under “What is not measured”"), ("Integrity", integrity)]
        rows.extend(("Limitation of the total", _quoted(text)) for text in served["limitations"])
    status = core_status.AUDIT_INCOMPLETE if own else TOTAL_COMPLETE
    rows.insert(1, ("Status of the total", f"{status}: {len(own)} gaps named under “What is not measured”"
                    if own else status))
    gaps.extend(f"{TOTAL_HEADING}: {gap}" for gap in own)
    return rows


def _how_often(occurrence: dict) -> list[tuple[str, str]]:
    """For each event of a scenario whose events come at frequencies of their own: how
    often it came in the simulated years, and how much of the figure it makes."""
    bad = occurrence["bad_years"]
    rows = [("What these are", f"Estimates: {occurrence['statement']}. A bad year is one of the "
             f"{bad['years']} worst of {bad['of']} simulated years.")]
    for event in occurrence["events"]:
        how = {"own_frequency": "at a frequency of its own", "measured_parts": "at the product of its three parts", "scenario_frequency": "at the scenario's frequency",
               "together": f"with {event['comes_with']}" + (", in a stated share of its cases" if event["share"] else ", always")
               }[event["comes"]]
        low, high = (share_text.times_a_year(value) for value in event["times_a_year_interval"])
        rows.append((event["event_key"], f"comes {how}: simulated {share_text.times_a_year(event['times_a_year'])} "
                     f"times a year (the simulation's own interval {low} to {high}); came in "
                     f"{share_text.per_cent(event['years_it_came_in'])} of the years; makes {share_text.per_cent(event['share_of_total'])} of the "
                     f"expected figure and {share_text.per_cent(event['share_of_bad_years'])} of the bad years"))
    return rows


def _together(together: dict, currency: str) -> list[tuple[str, str]]:
    """What was stated to rise together and what that does to the average and to the bad year;
    or that nobody stated anything."""
    if not together["stated"]:
        return [("Beside the bad year", together["says"])]
    rows = [("What this is", ("What a person stated of these costs. How far a word goes is an assumption of ours; nobody "
                              "measured it here."))]
    for link in together["statement"]["links"]:
        said = (f"rise {link['how']} together: {', '.join(link['figures'])}" if "how" in link else
                f"follow \u201c{link['cause']}\u201d: " + ", ".join(f"{one['figure']} {one['how']}" for one in link["follow"]))
        rows.append(("Stated", f"{said}. Why: {link['because']}"))
    for pair in together["pairs"]:
        far = pair["costliest_twentieth"]
        rows.append((" and ".join(pair["figures"]), (
            f"of the {far['draws']} draws in which the first is in its costliest twentieth, the second is too in "
            f"{far['of_them_both']} (by chance: about {far['draws'] // 20})")))
    if together["drawn_apart"]["figures"]:
        rows.append(("Not stated", f"{', '.join(together['drawn_apart']['figures'])}: {together['drawn_apart']['statement']}"))
    before, now = together["without_it"], together["with_it"]
    if before is not None:
        for label, key in (("The average", "mean"), ("The bad year or loss", "severe_plausible")):
            if before[key] is not None and now[key] is not None:
                rows.append((label, f"{now[key]} {currency} as stated; {before[key]} {currency} with every cost on its own"))
        worst = together.get("in_lockstep")
        if worst is not None and worst["severe_plausible"] is not None:
            rows.append(("The worst the linking alone can do", (
                f"a bad year or loss of {worst['severe_plausible']} {currency}, with {together['in_lockstep_means']}")))
        if now["standard_error_of_mean"] is not None:
            rows.append(("What it changes", (
                "Each figure keeps its very values, so before insurance the average moves by the simulation's own noise "
                f"only (its standard error is {now['standard_error_of_mean']} {currency}). A policy's deductible and limit "
                "can move the average that stays with you.")))
    return rows


def _short(value: str) -> str:
    """A figure of a part to three significant digits: more would read as known."""
    return f"{+Context(prec=3).create_decimal(value):f}"


def _evidence(evidence: dict) -> list[tuple[str, str]]:
    """The three parts of each frequency counted from records, side by side."""
    what = ("A frequency is attempts a year x the share that succeeds x the share of those that does harm. Each is drawn "
            "from its range, never used as one number; 9 in 10 draws of a measured one lie between low and high.")
    rows = [("What these are", what)]
    for event in evidence["events"]:
        for part in event["parts"]:
            low, base, high = (_short(part[point]) for point in ("low", "base", "high"))
            said = f"{part['standing']}: {base} ({low} to {high}); {part['rests_on']}"
            if part["author"]:
                said += f"; estimated by {part['author']}"
            said += f"; stated by {part['stated_by'] or 'not known'}"
            said += "".join(f"; {mark}" for mark in part["marks"])
            said += (f". With this part at its low the event comes {_short(part['frequency_at_low'])} times a year, at its "
                     f"high {_short(part['frequency_at_high'])}")
            rows.append((f"{event['event_key']}: {part['words']}", said))
        together = f"{_short(event['times_a_year_at_base'])} times a year; for the grade it is as good as its weakest part"
        rows.append((f"{event['event_key']}: the three together", together))
    rows.append(("What this does not say", "; ".join(evidence["does_not_say"])))
    return rows


def _under_policies(insurance: dict, currency: str) -> list[tuple[str, str]]:
    """What each stated policy paid, what stayed with the customer and why, and the figure on
    both sides of every open question."""

    def money(amounts: dict) -> str:
        return (f"{amounts['on_average'] or 'not known'} {currency} a year on average, "
                f"{amounts['in_a_bad_year'] or 'not known'} {currency} in a bad year")

    bad = insurance["bad_years"]
    about = (f"Estimates, {insurance['statement']}. {insurance['year'].capitalize()}. A bad year is one of the "
             f"{bad['years']} worst of {bad['of']} by {bad['by']}.")
    rows = [("What these are", about)]
    for policy in insurance["policies"]:
        used = policy["yearly_maximum_used_up"]
        said = "" if used is None else (f"; its yearly maximum was used up in {share_text.per_cent(used['share_of_years'])} of the years "
                                        f"and {share_text.per_cent(used['share_of_bad_years'])} of the bad ones")
        assumed = "".join(f"; {text}" for text in policy["not_stated"])
        rows.append((f"Policy {policy['key']}" + (f", above {policy['above']}" if policy["above"] else ""),
                     f"pays {money(policy['paid'])}{said}{assumed}"))
    for one in insurance["kept"]:
        where = [f"policy {one['policy']}"] * bool(one["policy"]) + ([one["kind"].replace("_", " ")] if one["kind"] else [])
        named = f" ({', '.join(one['components'])})" if one["components"] else ""
        rows.append(("Stays with you: " + (", ".join(where) or "every policy"), f"{one['words']}: {money(one)}{named}"))
    for one in insurance["open_questions"]:
        counted, other, gap = one["counted_figures"], one["otherwise_figures"], one["difference"]
        name = f"Not settled: {one['question'].replace('_', ' ')}" + (f" of {one['policy']}" if one["policy"] else "")
        said = (f"counted here: {one['words']['counted']}: {counted['mean'] or 'not known'} {currency} on average, bad year "
                f"{counted['severe_plausible']}. The other way: {one['words']['otherwise']}: {other['mean'] or 'not known'} "
                f"{currency}, bad year {other['severe_plausible']}. The difference is {gap['mean'] or 'not known'} {currency} "
                f"on average and {gap['severe_plausible'] or 'not known'} in a bad year")
        rows.append((name, said))
    return rows


def _oversight(oversight: dict, currency: str) -> list[tuple[str, str]]:
    """The figure at the chosen level of oversight and at the others, side by side."""
    condition, study = oversight["condition"], oversight["study"]
    stated = next(level["words"] for level in oversight["levels"] if level["stated_at"]) if any(
        level["stated_at"] for level in oversight["levels"]) else oversight["stated_at"]
    rows = [("What these are", f"Estimates, {condition}. The stated frequencies hold where {stated}; every other level "
             "multiplies them by a factor drawn from a range, never by one number.")]
    for level in oversight["levels"]:
        figures, often = level["figures"], level["times_as_often"]
        said = f"no figure: {level['refused']['code']}" if figures is None else (
            f"expected a year {figures['expected_annual_exposure'] or 'not known'} {currency}, one year in ten above "
            f"{figures['p90']} {currency}, bad year {figures['severe_plausible']} {currency}")
        times = [share_text.times_as_often(often[key]) for key in ("p10", "p50", "p90")]
        rows.append((level["words"] + (" (chosen)" if level["chosen"] else ""),
                     f"{condition}: {said}; {times[1]} times as often ({times[0]} to {times[2]}); {level['standing']}"))
    if oversight.get("held_to_one"):
        rows.append(("Where the factor stops", oversight["held_to_one"]))
    if study is None:
        rows.append(("Where the factor comes from", "stated by the owner, with the source named under the assumptions"))
    else:
        rows.append(("Where the factor comes from", f"{study['title']} ({study['where']}, {study['address']}): "
                     f"{study['incidents']} incidents, {study['finding']}, range {study['low']} to {study['high']}"))
        rows.append(("What the study does not show", "; ".join(study["does_not_show"])))
    return rows


def _pairs(held: list[em.Figure]) -> list[str]:
    """The figures this report sets beside each other -- gross and net, cash and
    market value, the exposure and its residual, the scenario and the deployment
    total -- each pair side by side with the core's reason it does not add."""
    def one(section: str, line: str, figure: str, total: bool = False) -> em.Figure | None:
        label = f"{LINE_LABELS[line]}{', total' if total else ''}: {figure}"
        return next((f for f in held if f.section == section and f.label == label and f.measure is not None), None)

    said = []
    for wanted in ((EXPOSURE_HEADING, "retained_cash", False), (EXPOSURE_HEADING, "market_value", False),
                   (RESIDUAL_HEADING, "gross_cash", False), (TOTAL_HEADING, "gross_cash", True)):
        for _key, figure in FIGURE_LABELS:
            left, right = one(EXPOSURE_HEADING, "gross_cash", figure), one(wanted[0], wanted[1], figure, wanted[2])
            if left is not None and right is not None:
                said.append(em.beside(left, right))
                break
    return said


def _measures(held: list[em.Figure]) -> list[tuple[str, str]]:
    """What kind of figure each amount of the report is: the rule, each kind shown
    in the core's words, the pairs set side by side, and every figure as a measure
    (or why it is not one)."""
    if not held:
        return [("Rule", em.RULE), ("", "no figure of loss or exposure is shown")]
    rows = [("Rule", em.RULE)]
    rows.extend((kind, em.KIND_MEANS[kind]) for kind in sorted({f.kind for f in held} - {em.UNKNOWN}))
    unknown = [figure for figure in held if figure.kind == em.UNKNOWN]
    if unknown:
        # Each reason once: every figure of unknown kind is then listed without it.
        reasons = "; ".join(dict.fromkeys(figure.why for figure in unknown))
        rows.append((em.UNKNOWN, f"{UNKNOWN_MEANS}: {reasons}"))
    rows.append(("Period", em.PERIOD_RULE))
    rows.append(("Basis", em.BASIS_RULE))
    rows.extend(("Side by side, never added", text) for text in _pairs(held))
    rows.extend((f"{figure.section}: {figure.label}",
                 f"{em.UNKNOWN}; not held as a measure; shown as recorded: {figure.shown}"
                 if figure.kind == em.UNKNOWN else em.said(figure)) for figure in held)
    return rows


def document(deployment) -> dict:
    """The report of ``deployment``, as plain text in sections; nothing escaped yet."""
    said = _said()
    selected, passed_over = select(deployment)
    gaps: list[str] = list(passed_over)
    held: list[em.Figure] = []
    scenario, inputs, occurrence, insurance, together = None, [], None, None, None
    beside = {"tolerance": None, "tail_shapes": None, "earlier_forecasts": None}
    sections = []
    versions = []
    for version in FinancialScenario.objects.filter(deployment=deployment).order_by("id"):
        review = latest_review(version.pk)
        shown = selected is not None and selected[0].pk == version.pk
        versions.append((version.title, f"{version.uuid}; recorded {version.recorded_at.date().isoformat()}; latest "
                         f"review: {review.verdict if review else 'none (draft)'}"
                         + ("; shown in this report" if shown else "; not shown")))
    summary_rows = [("Deployment", f"{deployment.name} ({deployment.uuid})"), ("Selection rule", said["selection"])]
    if selected is None:
        gaps.insert(0, NONE_SELECTED)
        summary_rows.append(("Scenario shown", "none"))
    else:
        version, built = selected
        bridge = built["currency_bridge"]
        scenario = {"uuid": str(version.uuid), "title": version.title, "simulation": built["simulation"]["uuid"],
                    "input_digest": built["simulation"]["input_digest"]}
        summary_rows += [
            ("Scenario shown", f"{version.title} ({version.uuid})"),
            ("As of", f"{bridge['valuation_date']} ({bridge['valuation_date_from']})"
             if bridge.get("valuation_date") else "not measured"),
            ("Validity grade", built["grade"] or "not graded"),
        ]
        if not bridge.get("valuation_date"):
            gaps.append(f"As-of date: not measured: {_quoted(bridge.get('not_reported'))}")
        if built["banner"]:
            gaps.append(f"{built['banner']}: {_quoted(built['banner_reason'])}")
        gaps.extend(f"{entry['kind']} {entry['id']}: {_quoted(entry['reason'])}" for entry in built["unknowns"])
        summary = {**built["summary"], "currency": built["currency"]["code"]}
        exposure = [("Basis", summary["basis"]), ("Currency", f"{built['currency']['code']} ({built['currency']['rounding']})")]
        sections.append((EXPOSURE_HEADING, exposure + _lines(summary, "", gaps, em.scenario_run(built),
                                                             EXPOSURE_HEADING, held)))
        together = built.get("together")
        if together is not None:
            sections.append((TOGETHER_HEADING, _together(together, built["currency"]["code"])))
        beside = {key: built[key] for key in beside}
        sections += _beside(built, gaps, held)
        sections.append((RESIDUAL_HEADING, _residual(version, gaps, held, said)
                         or [("", "not measured: named under \u201cWhat is not measured\u201d")]))
        occurrence = built.get("occurrence")
        if occurrence is not None:
            sections.append((OCCURRENCE_HEADING, _how_often(occurrence)))
            if occurrence.get("evidence") is not None:
                sections.append((EVIDENCE_HEADING, _evidence(occurrence["evidence"])))
            if occurrence["oversight"] is not None:
                sections.append((OVERSIGHT_HEADING, _oversight(occurrence["oversight"], built["currency"]["code"])))
        insurance = built.get("insurance")
        if insurance is not None:
            sections.append((INSURANCE_HEADING, _under_policies(insurance, built["currency"]["code"])))
        integrity, receipt = built["integrity"], built["receipt"]
        checks = f"{len(integrity['checks'])} checks of the stored rows ({', '.join(integrity['checks'])})"
        proof = [
            ("Run", f"{built['simulation']['uuid']}; recorded {built['simulation']['recorded_at']}; seed "
                    f"{built['simulation']['seed']}; {built['simulation']['draws']} draws"),
            ("Integrity", f"integrity checks verified: {checks}, none failed" if integrity["verified"]
             else f"integrity checks failed: {', '.join(integrity['failed'])}"),
        ]
        if receipt.get("receipt_id"):
            proof.append(("Receipt", f"receipt on record ({receipt['receipt_id']}, generated {receipt['generated_at']})"
                          f"; {said['receipt_binding']} {said['receipt_signature']}"))
        else:
            gaps.append(f"Receipt: not measured: {_quoted(receipt.get('not_reported'))}")
        sections.append(("Receipt and integrity", proof))
        assumptions = []
        for name, entry in sorted(built["parameters"].items()):
            if entry.get("withheld"):
                gaps.append(f"Assumption {name}: figures withheld: {_quoted(entry['withheld'])}")
            inputs.append({key: name if key == "name" else entry.get(key) for key in INPUT_FIELDS})
            assumptions.append((name, f"low {entry.get('low')}, base {entry.get('base')}, high {entry.get('high')} "
                                f"{entry.get('currency') or entry.get('unit')}; source {entry.get('source_type')}; "
                                f"evidence {entry.get('evidence_ref') or 'none named'}; effective "
                                f"{entry.get('effective_date')}"))
        if assumptions:
            # Inputs as stated, never measures: no kind and no gap (section 38.2).
            assumptions.insert(0, ("What these are", em.ASSUMPTIONS_ARE))
        sections.append((ASSUMPTIONS_HEADING, assumptions))
        sections.append(("Limitations", [("", _quoted(text)) for text in built["limitations"]]))
    sections.append((TOTAL_HEADING, _total(deployment, gaps, held, said)))
    sections.append((MEASURES_HEADING, _measures(held)))
    sections.insert(0,("Scenarios of this deployment", versions or [("", "no scenario version is recorded")]))
    status = core_status.AUDIT_INCOMPLETE if gaps else COMPLETE
    summary_rows.insert(1, ("Status", f"{status}: {len(gaps)} gaps named under “What is not measured”"
                            if gaps else status))
    sections.insert(0, ("Summary", summary_rows))
    sections.append(("What is not measured", [("", gap) for gap in gaps] or [("", "nothing this report covers")]))
    return {"title": f"{TITLE}: {deployment.name}", "status": status, "sections": sections,
            "measures": em.served(held), "deployment": str(deployment.uuid), "scenario": scenario,
            "assumptions": inputs, "not_measured": list(gaps), "occurrence": occurrence, "insurance": insurance,
            "together": together,
            **beside}


def json_document(served: dict) -> dict:
    """The report as JSON (``mythos.economics.exposure-report/v1``, section 38.3), from the same
    document the HTML and the PDF render: every figure as the typed measure it is,
    the assumptions as inputs as stated, the rule, the period and the basis, the input
    digest of the run shown, and every gap; with its own digest. Nothing is computed."""
    shown = served["scenario"]
    kinds = sorted({entry["kind"] for entry in served["measures"]})
    document = {
        "schema": JSON_SCHEMA,
        "deployment": served["deployment"],
        "title": served["title"],
        "status": served["status"],
        "scenario": None if shown is None else {key: shown[key] for key in ("uuid", "title", "simulation")},
        "input_digest": None if shown is None else shown["input_digest"],
        "rule": em.RULE,
        "period": em.PERIOD_RULE,
        "basis": em.BASIS_RULE,
        "kinds": {kind: em.KIND_MEANS.get(kind, UNKNOWN_MEANS) for kind in kinds},
        "measures": served["measures"],
        "assumptions": {"statement": em.ASSUMPTIONS_ARE, "inputs": served["assumptions"]},
        "not_measured": served["not_measured"],
        "tolerance": served.get("tolerance"),
        "tail_shapes": served.get("tail_shapes"),
        "earlier_forecasts": served.get("earlier_forecasts"),
        "together": served.get("together"),
    }
    if served.get("occurrence") is not None:
        # Only where the scenario shown states how often its events come.
        document["occurrence"] = served["occurrence"]
    if served.get("insurance") is not None:
        # Only where the scenario shown is insured by stated policies.
        document["insurance"] = served["insurance"]
    document["digest"] = report.digest_of(document)
    return document


# ------------------------------------------------------------------ rendering: every text escaped


def _e(text) -> str:
    return html.escape(str(text), quote=True)


_STYLE = ("body{font-family:sans-serif;max-width:60em;margin:2em auto;padding:0 1em;color:#111;background:#fff}"
          "th{text-align:left;vertical-align:top;padding-right:1em;font-weight:600}td{vertical-align:top}"
          "h2{border-bottom:1px solid #999;margin-top:1.5em}")


def render_html(served: dict) -> str:
    parts = [f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{_e(served['title'])}</title>"
             f"<style>{_STYLE}</style></head><body><h1>{_e(served['title'])}</h1>"]
    for heading, rows in served["sections"]:
        parts.append(f"<h2>{_e(heading)}</h2><table>")
        parts.extend(f"<tr><th>{_e(label)}</th><td>{_e(value)}</td></tr>" for label, value in rows)
        parts.append("</table>")
    parts.append("</body></html>")
    return "".join(parts)


def render_pdf(served: dict) -> bytes:
    """The same document as a PDF, deterministic for the same rows (``invariant``)."""
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate

    styles = getSampleStyleSheet()
    flow = [Paragraph(_e(served["title"]), styles["Title"])]
    for heading, rows in served["sections"]:
        flow.append(Paragraph(_e(heading), styles["Heading2"]))
        flow.extend(Paragraph(f"<b>{_e(label)}</b>: {_e(value)}" if label else _e(value), styles["BodyText"])
                    for label, value in rows)
    buffer = io.BytesIO()
    SimpleDocTemplate(buffer, invariant=1, pageCompression=0, title=served["title"]).build(flow)
    return buffer.getvalue()
