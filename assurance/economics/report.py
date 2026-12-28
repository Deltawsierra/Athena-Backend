"""The report JSON of a stored simulation result, and a scenario's own document
(MVP step 6; ``docs/economics/spec-v1.md``, section 27).

:func:`build_report` composes ONE result's report from what is stored, and only
that: the scenario version's rows, its build, the stored result, its Validity Card
and sensitivity analysis (step 8), its chart series (:mod:`.charts_service`) and its
receipt, where recorded. It runs no simulation, reads no clock and asks no engine.

- **Deterministic.** The same stored rows give the same bytes: canonical JSON (sorted
  keys, no whitespace, ASCII, no float, :func:`canonical_bytes`), every list in an
  order the rows fix, and no wall-clock field but the stored times (when the run
  started, finished and was recorded, when the card was issued, when the receipt
  was generated). A key order the stored JSON happens to have changes nothing.
- **Its own digest.** ``digest`` is ``sha256:`` and the SHA-256 of the canonical bytes
  of the report without it (:func:`digest_of`, :func:`verifies`).
- **Money at the currency's minor unit.** Every amount of loss the report states (a
  component's and an event's low, base and high, the summary's figures and bands, the
  chart series' losses and edges, the tornado's outcomes) is the stored amount
  rounded half-even to the minor unit (``Money.display_amount``): 0 places for JPY, 3
  for KWD. A parameter's own figures are shown as recorded: a cost per unit may lie
  below the minor unit (USD 0.375 a record).
- **A refusal is served as the refusal**, never as figures: a refused run has no
  summary, no series and no tornado, and the report says why.
- **Every stored row is checked before it is served** (review round 1, MEDIUM-1):
  the result's inputs and record give their digests, the card its digest, its grade
  column the grade its document states, and its reproduction the result's identity,
  the analysis the digest the card signs, and the series its digest and the result's
  identity (:func:`stored_row_failures`). A result whose rows fail a check is served
  as a refusal (``stored_row_unverified``, naming the checks), and a card that fails
  one counts as no card. The grade is the card DOCUMENT's, never the column's.
- **Unknown is not for capital decisions** (the owner-adopted default): a result
  graded Unknown -- or refused, or not graded at all, or unverified -- still shows
  whatever figures it may, with ``banner`` :data:`UNKNOWN_BANNER` and
  ``excluded_from_totals: true``. Nothing may sum such a result into a total, now or
  later: :func:`may_be_totalled` is the one test a total applies, and it fails
  closed.
- **One rule, two routes.** :func:`banner_reason` is the rule, and :func:`standing` is
  the scenario version's latest stored result under it: the report applies the first
  to its result, and the step-5 events route (``scenario_api``) serves the second
  beside its deterministic figures, which are not a result and stay. The deployment's
  scenario list (:func:`scenario_entry`, section 30) applies it to each version's
  latest exposure run too.
- **Stale is never silent** (E6, section 34): a completed exposure run whose
  dependencies moved since it ran -- a SPINE claim it rests on, its system state, an
  asset, finding or observed effect, its parameter set, a feed source, the engine
  release -- or that a check recorded stale, carries :data:`STALE_BANNER`, is
  ``excluded_from_totals`` and names every reason in ``banner_reason`` and
  ``unknowns`` (``kind: "stale"``): the banner stays :data:`UNKNOWN_BANNER` where
  another reason already excludes it, and ``banner_reason`` then names both
  (:func:`stale_reason`, :mod:`.continuous_service`). Read, never written: a report
  read writes nothing, and the run, its card and its receipt are never altered.
- **The valuation date and the currency bridge** (``currency_bridge``, schema v2,
  section 30): the run's valuation date, read from the stored rows the receipt
  reads it from, and the normalization record of each figure the run converted:
  each figure its build normalized (section 36), as the run's stored inputs hold it,
  so the input digest the integrity checks hold covers it (:data:`CONVERTED`), a
  source whose licence does not allow redistributing its raw data shown by its
  provenance only; none for a run whose build normalized nothing
  (:data:`NO_CONVERSION`). Nothing is converted or recomputed here.

Nothing here is on a stop path. This module imports nothing probabilistic: the step-8
and builder modules it reads are imported when a report is built, never at load.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from decimal import Decimal

from assurance.models import Deployment

from . import row_mac, run_normalization
from .engine import currency as _currency
from .engine import loss as engine_loss
from .engine import together as engine_together
from .engine.formulas import MARKET_VALUE
from .engine.money import Money
from .engine.pack_inputs import SCHEMAS as INDUSTRY_PACKS
from .engine.parameters import MONEY_UNITS, POINTS
from .models import (
    CARD_GRADES,
    SIMULATION_COMPLETED,
    CausalEffect,
    CustomerParameterSet,
    EffectFinding,
    FinancialExposureReceipt,
    FinancialParameter,
    FinancialScenario,
    FinancialValidityCard,
    LossComponent,
    LossEvent,
    RemediationOption,
    ScenarioBuild,
    SimulationCharts,
    SimulationResult,
    canonical_digest,
    card_digest,
)

#: The report's schema. v2 is v1 and ``currency_bridge``: the run's valuation date and
#: the normalization record of each figure the run converted (none: a run converts
#: nothing, :data:`NO_CONVERSION`). v1 stays readable: :func:`may_be_totalled` reads a
#: v1 report exactly as before.
REPORT_SCHEMA = "mythos.economics.report/v2"
REPORT_SCHEMA_V1 = "mythos.economics.report/v1"
#: Every report schema ever served, oldest first.
REPORT_SCHEMAS: tuple[str, ...] = (REPORT_SCHEMA_V1, REPORT_SCHEMA)
#: Where a run's valuation date is read from: its scenario build's as-of date (the date
#: the receipt signs as its valuation date, section 26.5), or, for a version with no
#: build, the latest as-of date of the components its stored inputs hold (the
#: receipt's rule too).
VALUATION_FROM_BUILD = "the scenario build's as-of date"
VALUATION_FROM_INPUTS = "the latest as-of date of the run's components, as its stored inputs hold them"
#: What the currency bridge says of a run's conversions. Nothing is converted inside a
#: run (an event, a policy or a component's inputs in another currency are refused,
#: ``currency_mismatch``), and no normalization record is stored for any figure, so
#: none is served; none is ever computed here.
NO_CONVERSION = (
    "every figure is stated in the reporting currency as recorded: a run converts nothing (an event, a policy or a "
    "component's inputs in another currency are refused, currency_mismatch), so no figure has a normalization "
    "record to serve, and none is computed here"
)
#: What the currency bridge says of a run whose build normalized figures (section 36).
CONVERTED = (
    "each figure the scenario build normalized into the reporting currency at the valuation date (section 36): the "
    "parameter-set figure as stated, the figure the run read in its place, and each point's normalization record "
    "with its chain, downgrades, conflicts and fallbacks, as the run's stored inputs hold them, so the input digest "
    "covers them; a source whose licence does not allow redistributing its raw data is shown by its provenance only, "
    "and the figures derived from it stand. Nothing is converted or recomputed here"
)
#: The scenario document's schema.
SCENARIO_SCHEMA = "mythos.economics.scenario/v1"
#: What a result graded Unknown, refused or not graded shows (the owner-adopted default).
UNKNOWN_BANNER = "Unknown: not for capital decisions"
#: What a completed exposure run carries where a dependency moved since it ran and
#: nothing else excludes it (E6, section 34): stale, never totalled as current.
STALE_BANNER = "Stale: a dependency changed since this run; not current until it is refreshed"
#: The reason a scenario version with no stored result is served with the banner (the
#: step-5 events route; a report is of a stored result, so it never says this).
NO_RESULT = "no simulation result is recorded for this scenario version: it is not graded"
#: The grade that is not for capital decisions.
UNKNOWN = "Unknown"
#: The grades a total may sum (an allow-list: anything else is refused).
GRADES_FOR_TOTALS = frozenset({"A", "B", "C", "D"})
#: The reason a result whose stored rows fail a check is served as a refusal.
STORED_ROW_UNVERIFIED = "stored_row_unverified"
#: The checks :func:`stored_row_failures` runs, in order: the result's (its inputs,
#: its record, and its MAC under the row key), the card's (its digest, its grade
#: column against its document, its reproduction against the result, its analysis
#: against the digest it signs, and its MAC), and the series' (its digest, its
#: identity against the result). The two MAC checks (review round 1 of #169, M1;
#: spec, section 35.9; :mod:`.row_mac`) run only where the row key is set: a report
#: lists the checks it ran (:func:`integrity_checks`).
RESULT_CHECKS = ("input_digest", "result_digest", "result_mac")
CARD_CHECKS = ("card_digest", "card_grade", "card_result", "sensitivity_digest", "card_mac")
#: The checks that need the row key.
MAC_CHECKS = ("result_mac", "card_mac")
CHARTS_CHECKS = ("charts_digest", "charts_result")
#: Where a receipt is recorded for the result (section 28 hardening, T5; spec,
#: section 35): the signed document binds the stored rows (:func:`receipt_binds`).
RECEIPT_CHECKS = ("receipt_binding",)
INTEGRITY_CHECKS = RESULT_CHECKS + CARD_CHECKS + CHARTS_CHECKS + RECEIPT_CHECKS
#: The check a scenario version whose build normalized figures adds (section 36): each
#: stored record and the two figures it names still hold (its digest, both figures,
#: every chain replayed). Listed only in such a version's reports, so every other
#: report's ``integrity.checks`` is as it was.
NORMALIZATION_CHECKS = ("normalizations",)
#: A line's figures, as the report names them (the run's record names the expected
#: annual loss ``expected_annual_exposure``).
FIGURES = ("p10", "p50", "p90", "mean", "expected_annual_loss", "severe_plausible")
#: The scenario's lines, in this order.
LINES = ("gross_cash", "retained_cash", "market_value")
#: The rounding money is shown with (section 11.3).
ROUNDING = "ROUND_HALF_EVEN, to the currency's minor unit"

#: The limitation that a run under stated policies answers in part.
PER_LOSS = "insurance applied per event occurrence, its limit included; no yearly aggregate limit"
UNDER_POLICIES = (
    "insurance is applied by the terms the customer stated, each loss in the order of its time within one policy year, "
    "the simulated one; whether an insurer would pay is not claimed"
)

#: The limitation that a run whose costs are stated to rise together answers in part.
APART = "no dependency between parameters beyond what a simulated year shares: no copula, no shared-cause event"
AS_STATED = (
    "the costs a person stated to rise together are drawn so, at levels that are assumptions of ours; every other cost "
    "is drawn as if it had nothing to do with them, and with how often an event comes"
)

#: What the report is not, stated in every report.
LIMITATIONS = (
    "estimates of loss with their uncertainty, from the stated inputs and the rules recorded with the run; not a "
    "prediction, a valuation or advice, and not calibrated against realised losses (no calibration set exists)",
    "one reporting currency: nothing is converted inside a run, and currency uncertainty is not in the figures",
    APART,
    "one frequency per scenario; each occurrence realises every event once",
    PER_LOSS,
    "the sensitivity tornado swings one parameter at a time; interactions are not shown",
    "a parameter's figures are as the customer, an expert, a benchmark or an observation states them; the evidence "
    "is named, not proven correct",
    "a result graded Unknown, refused, or not graded is not for capital decisions and is excluded from every total",
)


# ------------------------------------------------------------------ bytes


def canonical_bytes(document: Mapping) -> bytes:
    """The report's canonical JSON: sorted keys, no whitespace, ASCII, no float."""
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "ascii"
    )


def digest_of(report: Mapping) -> str:
    """``sha256:`` and the SHA-256 of the canonical bytes of ``report`` without its
    ``digest``."""
    body = {key: value for key, value in report.items() if key != "digest"}
    return "sha256:" + hashlib.sha256(canonical_bytes(body)).hexdigest()


def verifies(report: Mapping) -> bool:
    """Whether ``report`` carries the digest of its own canonical bytes."""
    return report.get("digest") == digest_of(report)


def stands(report: Mapping) -> bool:
    """Whether ``report`` is a sound account of its run: it carries the digest of its
    own bytes, of a completed result whose stored rows verified, graded A to D (an
    allow-list). Says nothing of whether the run is exposure: :func:`may_be_totalled`
    does. The ROI document reads a residual run's report through this."""
    try:
        genuine = verifies(report)
    except (TypeError, ValueError, AttributeError):
        return False
    return (
        genuine
        and report.get("status") == SIMULATION_COMPLETED
        and report.get("grade") in GRADES_FOR_TOTALS
        and (report.get("integrity") or {}).get("verified") is True
    )


def may_be_totalled(report: Mapping) -> bool:
    """Whether a total may sum ``report``'s figures. It fails closed (review round 1,
    LOW-4): only a report of a schema this module serves or served
    (:data:`REPORT_SCHEMAS`, v1 and v2: an ROI document or any other is refused) that
    carries the digest of its own bytes, of a completed
    result whose stored rows verified, not excluded from totals, graded A to D (an
    allow-list), and of a scenario's OWN run: ``residual_of`` present and null (a
    residual run under a remediation option is never exposure, section 28; a report
    without the key is refused). A forged, edited or stale report is refused. A total
    of several reports applies this to each, and leaves out every one it refuses (the
    owner-adopted default). A stale run's report (E6, section 34) is excluded from
    totals, so it is refused too: no total sums a stale run as current."""
    if not isinstance(report, Mapping) or report.get("schema") not in REPORT_SCHEMAS:
        return False
    if "residual_of" not in report or report["residual_of"] is not None:
        return False
    return stands(report) and report.get("excluded_from_totals") is False


# ------------------------------------------------------------------ the stored rows


def _digest(function, document) -> str | None:
    """``function(document)``, or ``None`` where the stored value cannot be digested."""
    try:
        return function(document)
    except (TypeError, ValueError):
        return None


def integrity_checks() -> tuple[str, ...]:
    """The checks :func:`stored_row_failures` runs now: every one of
    :data:`INTEGRITY_CHECKS`, but the MAC checks only where the row key is set."""
    if row_mac.row_key() is not None:
        return INTEGRITY_CHECKS
    return tuple(check for check in INTEGRITY_CHECKS if check not in MAC_CHECKS)


def result_digest_failures(result: SimulationResult) -> list[str]:
    """The result's plain-hash checks it fails: its inputs and its record."""
    failed = []
    if _digest(canonical_digest, result.inputs) != result.input_digest:
        failed.append("input_digest")
    if result.status == SIMULATION_COMPLETED:
        if not isinstance(result.record, dict) or _digest(canonical_digest, result.record) != result.result_digest:
            failed.append("result_digest")
    elif result.record is not None or result.result_digest:
        failed.append("result_digest")
    return failed


def _result_failures(result: SimulationResult) -> list[str]:
    failed = result_digest_failures(result)
    key = row_mac.row_key()
    if key is not None and not row_mac.macs_equal(result.row_mac, row_mac.result_mac(result, key)):
        failed.append("result_mac")
    return failed


def _card_failures(card: FinancialValidityCard | None, result: SimulationResult) -> list[str]:
    if card is None:
        return []
    failed = card_digest_failures(card, result)
    key = row_mac.row_key()
    if key is not None and not row_mac.macs_equal(card.row_mac, row_mac.card_mac(card, key)):
        failed.append("card_mac")
    return failed


def card_digest_failures(card: FinancialValidityCard, result: SimulationResult) -> list[str]:
    """The card's plain-hash and identity checks it fails against ``result``."""
    failed = []
    document = card.card if isinstance(card.card, dict) else {}
    if _digest(card_digest, card.card) != card.card_digest:
        failed.append("card_digest")
    grade = document.get("confidence_grade")
    if grade != card.confidence_grade or grade not in CARD_GRADES:
        failed.append("card_grade")
    reproduction = (document.get("fields") or {}).get("reproduction") or {}
    held = (reproduction.get("seed"), reproduction.get("draws"), reproduction.get("input_digest"),
            reproduction.get("result_digest"))
    identity = (card.simulation_id, card.scenario_id, card.deployment_id)
    if identity != (result.pk, result.scenario_id, result.deployment_id) or held != (
        result.seed, result.draws, result.input_digest, result.result_digest or None
    ):
        failed.append("card_result")
    analysis = None if card.sensitivity is None else _digest(canonical_digest, card.sensitivity)
    if analysis != reproduction.get("sensitivity_digest") or (card.sensitivity_digest or None) != analysis:
        failed.append("sensitivity_digest")
    return failed


def _charts_failures(row: SimulationCharts | None, result: SimulationResult, scenario: FinancialScenario
                     ) -> list[str]:
    if row is None:
        return []
    failed = []
    charts = row.charts if isinstance(row.charts, dict) else {}
    if _digest(canonical_digest, row.charts) != row.charts_digest or charts.get("schema") != row.schema:
        failed.append("charts_digest")
    record = result.record if isinstance(result.record, dict) else {}
    named = (charts.get("scenario_id"), charts.get("seed"), charts.get("draws"), charts.get("input_digest"),
             charts.get("outcomes_sha256"))
    identity = (row.simulation_id, row.scenario_id, row.deployment_id)
    if (
        identity != (result.pk, result.scenario_id, result.deployment_id)
        or result.status != SIMULATION_COMPLETED
        or named != (str(scenario.uuid), result.seed, result.draws, result.input_digest, record.get("outcomes_sha256"))
    ):
        failed.append("charts_result")
    return failed


def receipt_binds(
    receipt: FinancialExposureReceipt, card: FinancialValidityCard | None, result: SimulationResult,
    scenario: FinancialScenario,
) -> bool:
    """Whether the receipt recorded for ``result`` binds the stored rows it is served
    with (section 28 hardening, T5; spec, section 35). Plain hashing and comparison:
    no keyring, no engine, no signature check (``receipt_service.verify_stored_receipt``
    checks the signature). The stored document is exactly the payload its envelope
    carries; it names this result's scenario and tenant, and ``card``, by the digest
    the card's row records (whose own document gives it: ``card_digest``); its seed,
    draws and parameter-set digest are the result's; and its six figures are the
    result's record's, at the currency's minor unit. A record rewritten past the
    ORM with its digest, and the card's reproduction with the card's digest, no
    longer match what was signed: the result is served as a refusal
    (``stored_row_unverified``), never as a number."""
    from .receipt_service import ReceiptRefused, receipt_figures

    try:
        document = receipt.document
        payload = json.loads(base64.b64decode(receipt.envelope["payload"], validate=True).decode("utf-8"))
        if not isinstance(document, dict) or payload != document:
            return False
        if card is None or (receipt.simulation_id, receipt.card_id, receipt.scenario_id, receipt.deployment_id) != (
            result.pk, card.pk, result.scenario_id, result.deployment_id
        ):
            return False
        tenant = Deployment.objects.filter(pk=result.deployment_id).values_list("uuid", flat=True).first()
        if (document.get("scenario_id"), document.get("tenant_id")) != (str(scenario.uuid), str(tenant)):
            return False
        if (document.get("validity_card") or {}).get("digest") != card.card_digest:
            return False
        signed = document.get("simulation") or {}
        if (signed.get("seed"), signed.get("draws"), signed.get("parameter_set_digest")) != (
            int(result.seed), result.draws, result.input_digest
        ):
            return False
        figures = receipt_figures(result)
        held = document.get("result") or {}
        if held.get("reporting_currency") != result.record.get("reporting_currency"):
            return False
        return {name: (held.get(name) or {}).get("amount") for name in figures} == figures
    except (ReceiptRefused, KeyError, TypeError, ValueError, AttributeError, ArithmeticError, binascii.Error):
        return False


def _receipt_failures(receipt, card, result: SimulationResult, scenario: FinancialScenario) -> list[str]:
    if receipt is None:
        return []
    return [] if receipt_binds(receipt, card, result, scenario) else ["receipt_binding"]


#: :func:`stored_row_failures` reads the result's receipt itself unless one is passed.
_READ_IT = object()


def stored_row_failures(
    result: SimulationResult,
    card: FinancialValidityCard | None,
    charts: SimulationCharts | None,
    scenario: FinancialScenario,
    receipt=_READ_IT,
) -> list[str]:
    """The checks of :data:`INTEGRITY_CHECKS` (and, for a version whose build
    normalized figures, :data:`NORMALIZATION_CHECKS`) that the stored rows of
    ``result`` fail, in order (none: every row is as recorded). Plain hashing and
    decimal arithmetic: no engine, no numpy. ``receipt``: the result's recorded
    receipt, or ``None`` for none; read here when not passed."""
    if receipt is _READ_IT:
        receipt = FinancialExposureReceipt.objects.filter(simulation=result).first()
    return (
        _result_failures(result)
        + _card_failures(card, result)
        + _charts_failures(charts, result, scenario)
        + _receipt_failures(receipt, card, result, scenario)
        + _normalization_failures(scenario)
    )


def _normalized(scenario: FinancialScenario) -> bool:
    from .models import FigureNormalization

    return FigureNormalization.objects.filter(scenario=scenario).exists()


def _normalization_failures(scenario: FinancialScenario) -> list[str]:
    """``["normalizations"]`` where a figure the version's build normalized no longer
    holds its record (``run_normalization.verified``), else none."""
    if not _normalized(scenario):
        return []
    return ["normalizations"] if run_normalization.verified(scenario) is not None else []


def verified_grade(card: FinancialValidityCard | None, result: SimulationResult) -> str | None:
    """The grade of ``card``, from its DOCUMENT, where the card and ``result`` verify
    (:func:`stored_row_failures`), and where a receipt is recorded for the result, it
    binds them (:func:`receipt_binds`); ``None`` otherwise: a card that fails a check
    counts as no card."""
    if card is None or _result_failures(result) or _card_failures(card, result):
        return None
    receipt = FinancialExposureReceipt.objects.filter(simulation=result).first()
    if receipt is not None:
        scenario = FinancialScenario.objects.filter(pk=result.scenario_id).first()
        if scenario is None or not receipt_binds(receipt, card, result, scenario):
            return None
    return card.card["confidence_grade"]


def stale_reason(result: SimulationResult | None, now=None) -> tuple[str | None, list[dict], dict | None]:
    """Whether ``result`` is stale (E6, section 34): ``(why, unknowns, summary)`` --
    the reason a stale run is not current (``None`` where it is current or not
    assessed: a residual or refused run), the report's ``unknowns`` entries for it, and
    its state and reasons as a list line serves them. Reads, never writes, and never
    raises: freshness that cannot be read is stale, never current."""
    if result is None:
        return None, [], None
    try:
        from . import continuous_service

        freshness = continuous_service.safe_assess(result, now=now)
    except Exception as error:  # noqa: BLE001 - a report is always served; its freshness is then not vouched for
        why = (f"stale: dependencies_unverifiable (dependencies): continuous assurance could not be read "
               f"({type(error).__name__}): not current until it is refreshed")
        entry = {"kind": "stale", "id": "dependencies_unverifiable", "reason": why, "missing": ["dependencies"]}
        return why, [entry], {"state": "stale", "reasons": [{"code": "dependencies_unverifiable",
                                                              "dependency": "dependencies"}]}
    if freshness is None:
        return None, [], None
    return freshness.banner_reason(), freshness.unknowns(), freshness.summary()


def banner_reason(result: SimulationResult | None, grade: str | None, failed: list[str]) -> str | None:
    """Why ``result`` is not for capital decisions, or ``None`` where it may be totalled:
    a completed result whose stored rows verified (``failed`` is empty) and a ``grade``
    on the allow-list :data:`GRADES_FOR_TOTALS`. ``None`` for the result is a scenario
    version with none stored. It fails closed: a grade the list does not name is a
    reason. A reason is the one test of the banner (:data:`UNKNOWN_BANNER`) and of
    ``excluded_from_totals``, in the report and on the step-5 events route."""
    if result is None:
        return NO_RESULT
    if failed:
        return _unverified(failed)
    if result.status != SIMULATION_COMPLETED:
        return f"the run was refused ({result.refusal_code}): it has no figures"
    if grade is None:
        return "no Validity Card is recorded for this result: it is not graded"
    if grade == UNKNOWN:
        return "graded Unknown: Mythos cannot responsibly quantify this scenario"
    if grade not in GRADES_FOR_TOTALS:
        return f"graded {grade}: not a grade a total may sum"
    return None


def _with_stale(reason: str | None, stale: str | None) -> str | None:
    """The ``banner_reason`` of a run excluded for ``reason`` and stale for ``stale``:
    both where both hold, so no route is silent that a run is stale (review round 1 of
    #168, L2)."""
    if stale is None:
        return reason
    return stale if reason is None else f"{reason}; {stale}"


def standing(scenario: FinancialScenario, now=None) -> dict:
    """The banner rule applied to ``scenario``'s latest stored result, by record order
    (the result ``results/`` serves without ``?simulation=``): the ``grade`` (the card
    DOCUMENT's, only where every stored row verified, else ``None``), the ``banner``,
    ``excluded_from_totals`` and ``banner_reason``. Every row is checked as the report
    checks it (:func:`stored_row_failures`, the series' too), and a scenario version
    with no result is not graded. A stale run (E6) is excluded and its reasons named
    in ``banner_reason``, beside any other reason; it carries :data:`STALE_BANNER`
    where nothing else excludes it. Reads rows, hashes them and runs nothing else."""
    return _standing_of(scenario, latest_exposure_run(scenario), now=now)


def latest_exposure_run(scenario: FinancialScenario) -> SimulationResult | None:
    """``scenario``'s latest stored run, by record order, of its OWN runs, as
    ``results/`` serves them without ``?simulation=``: a residual run under a
    remediation option (section 28) is never the scenario's exposure."""
    return SimulationResult.objects.exposure_runs().filter(
        scenario=scenario, deployment_id=scenario.deployment_id
    ).order_by("-id").first()


def _standing_of(scenario: FinancialScenario, result: SimulationResult | None, now=None) -> dict:
    """The banner rule applied to ``result``, ``scenario``'s latest exposure run (see
    :func:`standing`), and its freshness (E6)."""
    return _standing_and_freshness(scenario, result, now)[0]


def _standing_and_freshness(scenario: FinancialScenario, result: SimulationResult | None, now=None
                            ) -> tuple[dict, dict | None]:
    card = charts = None
    failed: list[str] = []
    if result is not None:
        card = FinancialValidityCard.objects.filter(simulation=result).first()
        charts = SimulationCharts.objects.filter(simulation=result).first()
        failed = stored_row_failures(result, card, charts, scenario)
    grade = None if result is None or failed else verified_grade(card, result)
    reason = banner_reason(result, grade, failed)
    stale, _unknowns, freshness = stale_reason(result, now=now)
    standing = {
        "grade": grade,
        "banner": UNKNOWN_BANNER if reason is not None else STALE_BANNER if stale is not None else None,
        "excluded_from_totals": reason is not None or stale is not None,
        "banner_reason": _with_stale(reason, stale),
    }
    return standing, freshness


# ------------------------------------------------------------------ money


class _Shown:
    """Amounts of one currency, shown at its minor unit."""

    def __init__(self, code: str):
        self.code = code
        self.minor_unit = _currency.minor_units(code)

    def __call__(self, text) -> str | None:
        if text is None:
            return None
        amount = text.amount if isinstance(text, Money) else Decimal(text)
        return format(Money(amount, self.code).display_amount(), "f")

    def band(self, band) -> list | None:
        return None if band is None else [self(band[0]), self(band[1])]


# ------------------------------------------------------------------ parts


def _review(scenario: FinancialScenario) -> dict:
    from .builder import review_status

    return review_status(scenario)


def _scenario_part(scenario: FinancialScenario, deployment_uuid: str) -> dict:
    supersedes = None
    if scenario.supersedes_id:
        supersedes = str(FinancialScenario.objects.get(pk=scenario.supersedes_id).uuid)
    return {
        "uuid": str(scenario.uuid),
        "title": scenario.title,
        "deployment": deployment_uuid,
        "author": scenario.author_username or None,
        "recorded_at": scenario.recorded_at.isoformat(),
        "supersedes": supersedes,
        "review": _review(scenario),
    }


def _build_part(build: ScenarioBuild | None) -> dict | None:
    if build is None:
        return None
    return {
        "digest": build.build_digest,
        "builder": build.builder_version,
        "grouping": build.grouping_version,
        "pack": build.pack,
        "currency": build.currency,
        "as_of": build.as_of.isoformat(),
        "parameter_set": (build.inputs or {}).get("parameter_set"),
    }


def _policy(build: ScenarioBuild | None):
    # The version's policy, each term the build normalized read as its normalized figure.
    return run_normalization.policy_of(build)


def _loss_events(scenario: FinancialScenario, build: ScenarioBuild | None, shown: _Shown, *, figures: bool,
                 normalizations_hold: bool = True) -> list[dict]:
    """Each loss event's components and totals at low, base and high, step 4's
    Decimal figures shown at the minor unit, with the parameter each input reads.
    Without ``figures`` (a refused run) every amount is null: a refusal is served
    as the refusal, never as figures. Where the version's normalizations no longer
    hold (section 36) nothing reads them: no policy is applied, and no amount is shown."""
    policy = _policy(build) if normalizations_hold else None
    events = []
    for row in LossEvent.objects.filter(scenario=scenario).order_by("event_key", "id"):
        event = row.as_engine()
        assessment = engine_loss.assess(event, policy)
        components = []
        # In the report, by component key (review round 1): the order the rows were
        # inserted in, which step 7b's inputs keep, never changes a report.
        for component in sorted(event.components, key=lambda c: c.component_id):
            known = figures and component.status == "estimated"
            components.append(
                {
                    "component_id": component.component_id,
                    "family": component.family,
                    "cash": component.family != MARKET_VALUE,
                    "formula": [component.formula.formula_id, component.formula.version],
                    "status": component.status,
                    **{point.value: shown(component.at(point)) if known else None for point in POINTS},
                    "unknown_reason": component.unknown_reason,
                    "missing": list(component.missing),
                    "reads": {cited.input.name: cited.parameter.name for cited in component.inputs},
                }
            )

        def total(line: engine_loss.Total) -> dict:
            return {
                **{point.value: shown(line.at(point)) if figures else None for point in POINTS},
                "complete": line.complete,
                "reads_as": "the loss" if line.complete else "at least: the known components only",
            }

        events.append(
            {
                "event_key": row.event_key,
                "currency": row.currency,
                "effect": row.effect or None,
                "business_process": row.business_process,
                "trigger": row.trigger,
                "components": components,
                "gross_cash": total(assessment.gross.total),
                "retained_cash": None if assessment.insured is None else total(assessment.insured.retained),
                "market_value": None
                if not event.market_value_components
                else {**total(assessment.market_value), "never_added_to_cash": True},
            }
        )
    return events


def withheld_figures(inputs: Mapping) -> dict[str, str]:
    """The figures of a run (by name) whose values are withheld from a reader, and
    why: each normalized figure whose record is served provenance-only
    (:func:`served_conversion`: a source it read, or a conflict names, may not be
    redistributed), and each derived value taken across one. None for a run that
    normalized nothing."""
    held = (inputs or {}).get("normalizations") or []
    found = {}
    for record in held:
        reason = served_conversion(record).get("withheld")
        if reason is not None:
            found[record["figure"]] = reason
    for derived, contributors in sorted(((inputs or {}).get("derived") or {}).items()):
        taken = [found[name] for name in contributors if name in found]
        if taken:
            found[derived] = taken[0]
    return found


def _withhold(entry: dict, reason: str) -> dict:
    """``entry`` (a parameter as the inputs hold it) with its figures withheld."""
    return {**entry, **{point.value: None for point in POINTS}, "withheld": reason}


def _parameters(inputs: Mapping, restricted: Mapping[str, str] | None = None) -> dict:
    """Every parameter the run read, as its canonical inputs hold it, with what reads
    it (``read_by``): a component's input, a term of the policy, the frequency, or
    the derived value it was taken across into. A figure ``restricted`` names is
    served without its values (section 36.4): its provenance stands."""
    read_by: dict[str, list[str]] = {}
    for event in inputs.get("events", []):
        for component in event.get("components", []):
            for name, parameter in sorted(component.get("reads", {}).items()):
                read_by.setdefault(parameter, []).append(f"{event['event_key']}/{component['component_id']}.{name}")
    policy = inputs.get("policy") or {}
    for role, parameter in sorted((policy.get("terms") or {}).items()):
        read_by.setdefault(parameter, []).append(f"policy.{role}")
    if inputs.get("frequency"):
        read_by.setdefault(inputs["frequency"], []).append("frequency")
    for name in (inputs.get("occurrence") or {}).get("figures", []):
        read_by.setdefault(name, []).append("how often an event comes")
    for role, name in sorted(((inputs.get("insurance") or {}).get("terms") or {}).items()):
        read_by.setdefault(name, []).append(f"policy.{role}")
    for derived, contributors in sorted((inputs.get("derived") or {}).items()):
        for contributor in contributors:
            read_by.setdefault(contributor, []).append(f"derived:{derived}")
    restricted = restricted or {}
    return {
        name: (_withhold(parameter, restricted[name]) if name in restricted else parameter)
        | {"read_by": sorted(read_by.get(name, []))}
        for name, parameter in sorted(inputs.get("parameters", {}).items())
    }


def _block(block: Mapping | None, *, shown: _Shown, annual: bool, no_annual: str, missing: str) -> dict:
    """One line's summary, its money at the minor unit, and why each figure that is
    not reported is not."""
    if block is None:
        return {"not_reported": missing}
    figures = {key: block.get(key) for key in ("p10", "p50", "p90", "mean", "severe_plausible")}
    figures["expected_annual_loss"] = block.get("expected_annual_exposure")
    not_reported: dict[str, str] = {}
    mean_undefined = block.get("mean_undefined") or []
    error_undefined = block.get("standard_error_undefined") or []
    if figures["mean"] is None:
        not_reported["mean"] = (
            f"the mean does not exist: {', '.join(mean_undefined)} has an infinite mean; the percentiles are given"
        )
    if figures["expected_annual_loss"] is None:
        not_reported["expected_annual_loss"] = no_annual if not annual else not_reported.get("mean", "no mean")
    if block.get("standard_error_of_mean") is None:
        not_reported["standard_error_of_mean"] = (
            f"no standard error: {', '.join(error_undefined)} has an infinite variance, so a band from the sample "
            "would not cover at its level" if error_undefined else not_reported.get("mean", "no mean")
        )
    bands = {key: shown.band(band) for key, band in sorted((block.get("bands") or {}).items())}
    for key, band in bands.items():
        if band is None:
            not_reported[f"bands.{key}"] = not_reported.get("standard_error_of_mean", "no band")
    return {
        **{key: shown(value) for key, value in figures.items()},
        "standard_error_of_mean": shown(block.get("standard_error_of_mean")),
        "bands": bands,
        "not_reported": not_reported,
    }


def _summary(result: SimulationResult, shown: _Shown) -> dict:
    record = result.record
    scenario = record["scenario"]
    basis = record["basis"]
    statement = record["occurrences"]["statement"]
    missing = {
        "gross_cash": "no gross cash line",
        "retained_cash": "no insurance policy: the parameter-set version states no deductible and limit",
        "market_value": "no market-value component is known",
    }
    annual = basis == "annual_loss"
    lines = {
        line: _block(scenario.get(line), shown=shown, annual=annual, no_annual=f"no frequency: {statement}",
                     missing=missing[line])
        for line in LINES
    }
    per_occurrence = None
    if annual:
        held = scenario.get("per_occurrence")
        per_occurrence = (
            {"not_reported": "too few occurrences across the run's years to summarise one (step 7a's minimum draws)"}
            if held is None
            else {
                line: _block(held.get(line), shown=shown, annual=False,
                             no_annual="a figure of one occurrence: the expected annual loss is the annual line's",
                             missing=missing[line])
                for line in ("gross_cash", "retained_cash")
            }
        )
    return {
        "basis": basis,
        "statement": statement,
        "headline": scenario.get("headline"),
        "evaluated_by": scenario.get("evaluated_by"),
        "severe_percentile": record.get("severe_percentile"),
        "confidence_level": record.get("confidence_level"),
        "complete": scenario.get("complete"),
        "unknown_components": list(scenario.get("unknown_components") or []),
        "aggregate_limit_exceeded_share": scenario.get("aggregate_limit_exceeded_share"),
        "lines": lines,
        "per_occurrence": per_occurrence,
    }


def _charts(row: SimulationCharts | None, result: SimulationResult, shown: _Shown, withheld: str | None = None
            ) -> dict:
    if withheld is not None:
        return {"not_reported": withheld}
    if row is None:
        reason = (
            "a refused run has no figures to chart"
            if result.status != SIMULATION_COMPLETED
            else "no chart series is recorded for this result: simulating it again records them"
        )
        return {"not_reported": reason}
    charts = row.charts
    lines = {}
    for line in LINES:
        series = (charts.get("lines") or {}).get(line)
        if series is None:
            lines[line] = None
            continue
        histogram = series["histogram"]
        lines[line] = {
            "exceedance": [
                {**point, "loss": shown(point.get("loss"))} for point in series["exceedance"]
            ],
            "histogram": {
                "width": shown(histogram["width"]),
                "bins": [
                    {"lower": shown(b["lower"]), "upper": shown(b["upper"]), "count": b["count"]}
                    for b in histogram["bins"]
                ],
                "above": {"lower": shown(histogram["above"]["lower"]), "upper": None,
                          "count": histogram["above"]["count"]},
                "draws": histogram["draws"],
            },
        }
    return {
        "digest": row.charts_digest,
        "schema": row.schema,
        "basis": charts.get("basis"),
        "method": charts.get("method"),
        "lines": lines,
    }


#: The money units, as the canonical inputs spell them.
_MONEY_UNITS = frozenset(unit.value for unit in MONEY_UNITS)


def _occurrence(record: Mapping, shown: _Shown) -> dict:
    """How often each event came in the simulated years and what it makes of the figure,
    and, where a level of oversight is stated, the figure at every level side by side,
    its money at the minor unit. Every one of them is an estimate."""
    served = {"schema": record["schema"], **record["occurrence"]}
    oversight = record.get("oversight")
    served["oversight"] = None if oversight is None else {
        **oversight,
        "levels": [
            {**level, "figures": None if level["figures"] is None
             else {key: shown(value) for key, value in level["figures"].items()}}
            for level in oversight["levels"]
        ],
    }
    return served


def _together(record: Mapping, shown: _Shown) -> dict:
    """Which costs rise together, as stated, and what that does to the average year and to the
    bad year. Where nobody stated anything it says so, beside the bad year."""
    held = record.get("together")
    if held is None:
        return {"stated": False, "says": f"Nobody stated which costs rise together: they are {engine_together.APART}. "
                "A bad year can then look better than it is."}
    counts = {key: None if one is None else {name: None if value is None else shown(value) for name, value in one.items()}
              for key, one in (("with_it", held["with_it"]), ("without_it", held["without_it"]), ("in_lockstep", held.get("in_lockstep")))}
    return {"stated": True, "levels": dict(engine_together.LEVEL_WORDS), **held, **counts}


def _insurance(record: Mapping, shown: _Shown) -> dict:
    """What each stated policy paid, how often its yearly maximum was used up, what stayed with
    the customer and why, and the figure on both sides of every open question, its money at
    the minor unit. Every one of them is an estimate, by the terms stated."""

    def money(one: Mapping, *names: str) -> dict:
        return {name: None if one[name] is None else shown(one[name]) for name in names}

    held = record["insurance"]
    ways, sides = ("on_average", "in_a_bad_year"), ("counted_figures", "otherwise_figures", "difference")
    return {
        **held,
        "policies": [{**policy, "paid": money(policy["paid"], *ways)} for policy in held["policies"]],
        "kept": [{**one, **money(one, *ways)} for one in held["kept"]],
        "open_questions": [{**one, **{side: money(one[side], *one[side]) for side in sides}} for one in held["open_questions"]],
    }


def _none(value) -> None:
    return None


def _beside_the_curve(result: SimulationResult, shown: _Shown, code: str, withheld: str | None,
                      only: str | None = None) -> dict:
    """The accepted lines the result is held against, its bad-year figure under two other
    shapes of the tail, and how earlier forecasts of its scenario fared. Each is read apart, and
    a fault in one is said in its place: none ever keeps the report from being served, and none
    changes a figure of it."""
    if result.status != SIMULATION_COMPLETED:
        withheld = "a refused run has no figures"
    parts = {}
    for name, read in (("tolerance", _held_against_lines), ("tail_shapes", _tail_shapes),
                       ("earlier_forecasts", _earlier_forecasts)):
        if only is not None and name != only:
            continue
        try:
            parts[name] = read(result, shown, code, withheld)
        except _currency.CurrencyTableInvalid:
            raise
        except Exception as error:  # noqa: BLE001 - said in its place, and the report stands
            parts[name] = {"not_reported": f"it could not be read ({type(error).__name__})"}
    return parts


def _held_against_lines(result, shown, code, withheld) -> dict:
    from . import tolerance

    return tolerance.held(result, shown, code, unverified=withheld)


def _tail_shapes(result, shown, code, withheld) -> dict:
    from . import tail_service

    return {"not_reported": withheld} if withheld is not None else tail_service.served(result, shown, code)


def _earlier_forecasts(result, shown, code, withheld) -> dict:
    from . import forecasts

    return forecasts.fared(result)


def held_against_lines(result: SimulationResult) -> dict:
    """``result`` held against the lines in force, its stored rows checked first."""
    failed = stored_row_failures(result, None, None, FinancialScenario.objects.get(pk=result.scenario_id), None)
    code = result.inputs.get("reporting_currency")
    return _beside_the_curve(result, _Shown(code), code, _unverified(failed) if failed else None,
                             "tolerance")["tolerance"]


def _sensitivity(card: FinancialValidityCard | None, shown: _Shown, units: Mapping[str, str] | None = None,
                 withheld: str | None = None, restricted: Mapping[str, str] | None = None) -> dict:
    if withheld is not None:
        return {"not_reported": withheld}
    if card is None or card.sensitivity is None:
        return {"not_reported": "no sensitivity analysis is recorded for this result"
                if card is None else "a refused run has nothing to analyse"}
    units = units or {}
    analysis = card.sensitivity
    tornado = []
    for entry in analysis.get("ranked", []):
        swing = entry.get("swing")
        # A money parameter's quantiles are money: at the minor unit, as every amount
        # the report states (review round 1, LOW-3); any other's as the analysis has them.
        quantile = shown if units.get(entry.get("name")) in _MONEY_UNITS else (lambda value: value)
        if entry.get("name") in (restricted or {}):
            # A restricted normalized figure's own quantiles are withheld; the outcomes stand.
            quantile = _none
        tornado.append(
            {
                **{k: v for k, v in entry.items() if k != "swing"},
                "swing": None
                if swing is None
                else {
                    "p10": quantile(swing["p10"]), "p50": quantile(swing["p50"]), "p90": quantile(swing["p90"]),
                    "low_outcome": shown(swing["low_outcome"]), "high_outcome": shown(swing["high_outcome"]),
                },
            }
        )
    baseline = analysis.get("swing_baseline") or {}
    return {
        "digest": card.sensitivity_digest,
        "method": analysis.get("method"),
        "basis": analysis.get("basis"),
        "output": "gross_cash",
        "output_varies": analysis.get("output_varies"),
        "baseline": {"outcome": shown(baseline.get("outcome")), "frequency_at": baseline.get("frequency_at")},
        "tornado": tornado,
        "fixed": [
            {**fixed, "value": None, "withheld": restricted[fixed.get("name")]}
            if isinstance(fixed, dict) and fixed.get("name") in (restricted or {}) else fixed
            for fixed in analysis.get("fixed") or []
        ] if restricted else analysis.get("fixed"),
        "not_in_gross_cash": analysis.get("not_in_gross_cash"),
        "per_occurrence": analysis.get("per_occurrence"),
        "statements": analysis.get("statements"),
    }


#: The card's fields the report carries as they are (none holds an amount of loss).
_CARD_FIELDS = (
    "confidence_grade",
    "customer_specific_share",
    "benchmark_derived_share",
    "expert_estimated_share",
    "last_calibrated",
    "data_freshness",
    "system_fingerprint",
    "technical_evidence",
    "unknown_variables",
    "reproduction",
)


def _model(card: FinancialValidityCard | None) -> dict | None:
    """The model release the card records (section 26.5): its version token and build
    digest; ``None`` where no card is recorded."""
    if card is None:
        return None
    model = card.card.get("fields", {}).get("model_version") or {}
    return {"version": model.get("version"), "build_digest": model.get("build_digest")}


def _card(card: FinancialValidityCard | None, unverified: bool = False) -> dict:
    if unverified:
        return {"not_reported": "the Validity Card recorded for this result does not verify against its digest, its "
                "grade or its result: it counts as no card, and the result is not graded"}
    if card is None:
        return {"not_reported": "no Validity Card is recorded for this result: it is not graded"}
    fields = card.card.get("fields", {})
    return {
        "digest": card.card_digest,
        "schema": card.schema,
        "issued_at": card.issued_at.isoformat(),
        "grade": card.card["confidence_grade"],
        "model_version": _model(card),
        "reviewer_status_at_issue": card.card.get("reviewer_status"),
        "fields": {name: fields.get(name) for name in _CARD_FIELDS},
        "statement": "the card's figures and most sensitive variables are this report's summary and tornado, at the "
        "minor unit; the whole card is the stored record its digest names",
    }


def _receipt(receipt: FinancialExposureReceipt | None) -> dict:
    if receipt is None:
        return {"not_reported": "no Financial Exposure Receipt is recorded for this result"}
    return {
        "receipt_id": receipt.receipt_id,
        "key_id": receipt.key_id,
        "generated_at": receipt.generated_at.isoformat(),
        "document_digest": canonical_digest(receipt.document),
        "validity_card_digest": (receipt.document.get("validity_card") or {}).get("digest"),
        "verified": False,
        "statement": "a reference, not verified by this report: the signature is verified against the engine's "
        "published keyring (receipt_service.verify_stored_receipt)",
    }


def served_snapshots(scenario: FinancialScenario) -> dict:
    """The scenario version's source snapshots with their content hashes recomputed
    from the stored rows, or why they are not reported (``source_snapshot_mismatch``)."""
    from .receipt_service import ReceiptRefused, source_snapshots

    try:
        return {"snapshots": source_snapshots(scenario)}
    except ReceiptRefused as refused:
        return {"not_reported": f"{refused.code}: {refused.detail}"}


def _currency_bridge(result: SimulationResult, build: ScenarioBuild | None, code: str, failed: list[str]) -> dict:
    """The run's valuation date and the normalization record of each figure it
    converted (section 30), from stored values only, never recomputed: the date is
    the build's as-of date, or for a version with no build the latest as-of date of
    the components its stored inputs hold, read only where they still give their
    digest; ``conversions`` is the record of each figure the build normalized as the
    stored inputs hold it, each served by :func:`served_conversion` (:data:`CONVERTED`),
    never from inputs that no longer give their digest; empty for a run whose build
    normalized nothing (:data:`NO_CONVERSION`)."""
    valuation: dict = {"valuation_date": None, "valuation_date_from": None}
    if build is not None:
        valuation = {"valuation_date": build.as_of.isoformat(), "valuation_date_from": VALUATION_FROM_BUILD}
    elif "input_digest" in failed:
        valuation["not_reported"] = (
            f"{STORED_ROW_UNVERIFIED}: the stored inputs no longer give the run's input digest, and the version has "
            "no build to read the valuation date from"
        )
    else:
        dates = sorted(
            component["as_of"]
            for event in (result.inputs.get("events") or [])
            for component in (event.get("components") or [])
            if isinstance(component.get("as_of"), str)
        )
        if dates:
            valuation = {"valuation_date": dates[-1], "valuation_date_from": VALUATION_FROM_INPUTS}
        else:
            valuation["not_reported"] = "the version has no build, and its stored inputs hold no component's as-of date"
    held = None if "input_digest" in failed else (result.inputs or {}).get("normalizations")
    if held:
        return {**valuation, "reporting_currency": code, "conversions": [served_conversion(r) for r in held],
                "statement": CONVERTED}
    if "input_digest" in failed and (result.inputs or {}).get("normalizations"):
        # Never served from inputs that no longer give their digest.
        return {**valuation, "reporting_currency": code, "conversions": [], "statement": CONVERTED,
                "conversions_not_reported": (
                    f"{STORED_ROW_UNVERIFIED}: the stored inputs no longer give the run's input digest")}
    return {**valuation, "reporting_currency": code, "conversions": [], "statement": NO_CONVERSION}


def served_conversion(record: Mapping) -> dict:
    """One figure's normalization record as the bridge serves it (the section-28
    audit's T7, as a portfolio serves a member's normalisation): as stored where every
    source it read, and every source a conflict names, may be redistributed (``open``,
    ``customer``); otherwise each point's record with every raw rate and index value,
    and every number made from them, withheld (provenance only), and so the
    normalized figures. The stored inputs keep the whole record; the figures stand."""
    from .portfolio import served_normalization

    policy = {"sources": list(record.get("sources") or [])}
    points, withheld = {}, None
    for name, point in sorted((record.get("points") or {}).items()):
        served = served_normalization({"record": point}, policy)
        points[name] = served["record"]
        withheld = withheld or served.get("withheld")
    entry = {**record, "points": points}
    if withheld is not None:
        normalized = dict(record.get("normalized") or {})
        normalized.update({point: None for point in ("low", "base", "high")})
        entry.update(
            normalized=normalized,
            conflicts=[c for c in (points.get("base") or {}).get("conflicts") or []],
            withheld=withheld,
        )
    return entry


def _unknowns(result: SimulationResult, events: list[dict], failed: list[str]) -> list[dict]:
    found = []
    for event in events:
        for component in event["components"]:
            if component["status"] != "estimated":
                found.append(
                    {
                        "kind": "component",
                        "id": f"{event['event_key']}/{component['component_id']}",
                        "reason": component["unknown_reason"],
                        "missing": component["missing"],
                    }
                )
    if result.status != SIMULATION_COMPLETED:
        found.append({"kind": "refusal", "id": result.refusal_code, "reason": result.refusal_detail, "missing": []})
    if failed:
        found.append({"kind": "integrity", "id": STORED_ROW_UNVERIFIED, "reason": _unverified(failed),
                      "missing": list(failed)})
    return found


def _unverified(failed: list[str]) -> str:
    return (
        f"{STORED_ROW_UNVERIFIED}: the stored rows fail {', '.join(failed)}: a row no longer gives its digest, or "
        "names another result; served as a refusal"
    )


# ------------------------------------------------------------------ the report


def build_report(result: SimulationResult) -> dict:
    """The report of ``result``, with its digest: see the module's rules."""
    scenario = FinancialScenario.objects.get(pk=result.scenario_id)
    build = ScenarioBuild.objects.filter(scenario=scenario).first()
    deployment_uuid = str(Deployment.objects.get(pk=scenario.deployment_id).uuid)
    code = build.currency if build is not None else result.inputs.get("reporting_currency")
    shown = _Shown(code)
    card = FinancialValidityCard.objects.filter(simulation=result).first()
    receipt = FinancialExposureReceipt.objects.filter(simulation=result).first()
    charts = SimulationCharts.objects.filter(simulation=result).first()
    # Every stored row checked before it is served (review round 1, MEDIUM-1).
    failed = stored_row_failures(result, card, charts, scenario, receipt)
    # A receipt that no longer binds the rows leaves the card unverified too: the
    # card, the record, or both, are not what was signed.
    card_unverified = card is not None and any(check in CARD_CHECKS + RECEIPT_CHECKS for check in failed)
    if card_unverified:
        card = None  # a card that fails a check counts as no card
    if any(check in CHARTS_CHECKS for check in failed):
        charts = None
    completed = result.status == SIMULATION_COMPLETED
    figures = completed and not failed
    grade = card.card["confidence_grade"] if card is not None else None
    withheld = _unverified(failed) if failed else None
    why = banner_reason(result, grade, failed)
    # A stale run (E6, section 34) is excluded and says why, where nothing else does.
    stale, stale_unknowns, _freshness = stale_reason(result)
    events = _loss_events(scenario, build, shown, figures=figures, normalizations_hold="normalizations" not in failed)
    record = result.record if completed and "result_digest" not in failed and "result_mac" not in failed else None
    if not completed:
        refusal = {"code": result.refusal_code, "detail": result.refusal_detail}
    elif failed:
        refusal = {"code": STORED_ROW_UNVERIFIED, "detail": withheld}
    else:
        refusal = None
    if figures:
        summary = _summary(result, shown)
    elif failed:
        summary = {"not_reported": withheld}
    else:
        summary = {"not_reported": f"refused: {result.refusal_code}"}
    units = {name: (entry or {}).get("unit") for name, entry in (result.inputs.get("parameters") or {}).items()} \
        if "input_digest" not in failed and "result_mac" not in failed else {}
    # A normalized figure read from a source whose licence does not allow redistributing
    # its raw data is withheld wherever the report would show it (section 36.4).
    restricted = {} if "input_digest" in failed else withheld_figures(result.inputs)
    # A residual run under a remediation option (section 28) is marked at the top
    # level, and is excluded from every total whatever its grade: it is the scenario
    # as the option would leave it, never its exposure.
    residual_of = None
    if result.remediation_id is not None:
        option = RemediationOption.objects.filter(pk=result.remediation_id).values_list("uuid", "option_digest").first()
        residual_of = {
            "option": None if option is None else str(option[0]),
            "option_digest": None if option is None else option[1],
            "statement": "a residual run under a remediation option: the scenario as the option would leave it, "
            "never its exposure, and excluded from every total",
        }
    report = {
        "schema": REPORT_SCHEMA,
        "scenario": _scenario_part(scenario, deployment_uuid),
        "build": _build_part(build),
        "simulation": {
            "uuid": str(result.uuid),
            "status": result.status,
            "seed": result.seed,
            "draws": result.draws,
            "severe_percentile": result.severe_percentile,
            "basis": None if record is None else record["basis"],
            "input_digest": result.input_digest,
            "result_digest": result.result_digest or None,
            "outcomes_sha256": None if record is None else record["outcomes_sha256"],
            "started_at": result.started_at.isoformat(),
            "finished_at": result.finished_at.isoformat(),
            "recorded_at": result.recorded_at.isoformat(),
        },
        "versions": result.versions,
        "model": _model(card),
        "source_snapshots": served_snapshots(scenario),
        "currency": {"code": code, "minor_unit": shown.minor_unit, "rounding": ROUNDING},
        "currency_bridge": _currency_bridge(result, build, code, failed),
        "status": result.status,
        "refusal": refusal,
        "integrity": {
            "verified": not failed,
            "checks": list(integrity_checks()) + (list(NORMALIZATION_CHECKS) if _normalized(scenario) else []),
            "failed": list(failed),
        },
        "grade": grade,
        "banner": UNKNOWN_BANNER if why is not None else STALE_BANNER if stale is not None else None,
        "excluded_from_totals": why is not None or stale is not None or residual_of is not None,
        "banner_reason": _with_stale(why, stale),
        "residual_of": residual_of,
        "loss_events": events,
        "parameters": _parameters(result.inputs, restricted) if "input_digest" not in failed else {
            "not_reported": f"{STORED_ROW_UNVERIFIED}: the stored inputs no longer give the run's input digest"
        },
        "summary": summary,
        "charts": _charts(charts, result, shown, withheld),
        **_beside_the_curve(result, shown, code, withheld),
        "sensitivity": _sensitivity(card, shown, units, withheld, restricted),
        "validity_card": _card(card, unverified=card_unverified),
        "receipt": _receipt(receipt),
        "limitations": list(LIMITATIONS) + pack_limitations(build, scenario),
        "unknowns": _unknowns(result, events, failed) + stale_unknowns,
    }
    if "lines" in summary and result.record.get("occurrence"):
        # Only a run whose events, or level of oversight, are stated.
        report["occurrence"] = _occurrence(result.record, shown)
    if "lines" in summary and result.record.get("insurance"):
        # Only a run under stated policies.
        report["insurance"] = _insurance(result.record, shown)
        report["limitations"] = [UNDER_POLICIES if text == PER_LOSS else text for text in report["limitations"]]
    if "lines" in summary:
        report["together"] = _together(result.record, shown)
        if result.record.get("together"):
            report["limitations"] = [AS_STATED if text == APART else text for text in report["limitations"]]
    report["digest"] = digest_of(report)
    return report


def pack_limitations(build: ScenarioBuild | None, scenario: FinancialScenario) -> list[str]:
    """What an industry pack's scenario is read with, after the report's own
    limitations (E7, spec section 37.3): the pack it was built under, with the digest
    of the content it was built under, the cautions of the templates its effects were
    assigned to, and what the pack never prices -- each as the BUILD recorded it
    (:meth:`ScenarioBuild.pack_record`), never as the registry holds it now, so a
    release that no longer holds the pack still states them, and says so. None for a
    banking build: its report is the report it was before E7."""
    record = build.pack_record() if build is not None else None
    if record is None:
        return []
    statements = [
        (
            f"built under the industry pack {record['id']} (content {record['digest']}): its templates, its "
            "customer-input schema and every figure they read are recorded with the build; the pack is not "
            "calibrated against realised losses"
        )
    ]
    if record["id"] not in INDUSTRY_PACKS:
        statements.append(
            f"this release does not hold the industry pack {record['id']}: the cautions and exclusions below are the "
            "ones recorded with the build"
        )
    statements.extend(c for c in record["cautions"] if c not in statements)
    statements.extend(e for e in record["excluded"] if e not in statements)
    return statements


# ------------------------------------------------------------------ the scenario


def scenario_document(scenario: FinancialScenario) -> dict:
    """A scenario version as its GET serves it: the scenario and its build; every
    parameter it reads with its provenance (its parent, source, evidence, dates,
    stated distribution and what reads it); its validity, each simulation result
    with its grade; and its evidence as SPINE ids, never copies."""
    from .receipt_service import spine_evidence

    deployment_uuid = str(Deployment.objects.get(pk=scenario.deployment_id).uuid)
    build = ScenarioBuild.objects.filter(scenario=scenario).first()
    rows = list(FinancialParameter.objects.filter(scenario=scenario).order_by("name", "id"))
    version = None
    if build is not None:
        version = CustomerParameterSet.objects.get(pk=build.parameter_set_id)
        rows += list(FinancialParameter.objects.filter(parameter_set=version).order_by("name", "id"))
    by_uuid = {str(row.uuid): row for row in rows}
    read_by: dict[str, list[str]] = {}
    for event in LossEvent.objects.filter(scenario=scenario).order_by("event_key", "id"):
        for component in LossComponent.objects.filter(loss_event=event).order_by("id"):
            for name, cited in sorted(component.cited_parameters.items()):
                read_by.setdefault(cited, []).append(f"{event.event_key}/{component.component_key}.{name}")
    for row in rows:
        for contributor in row.derived_from:
            read_by.setdefault(contributor, []).append(f"derived:{row.name}")
        if row.scenario_id is not None and row.name == "frequency":
            read_by.setdefault(str(row.uuid), []).append("frequency")
    policy = None if version is None else run_normalization.policy_of(build)
    figures = run_normalization.stored(scenario)
    for figure in figures:
        read_by.setdefault(str(figure.native.uuid), []).append(f"normalized:{figure.normalized.name}")
    restricted = withheld_figures({"normalizations": [figure.record for figure in figures]})
    for row in rows:
        taken = [restricted[by_uuid[u].name] for u in row.derived_from if u in by_uuid and by_uuid[u].name in restricted]
        if taken:
            restricted.setdefault(row.name, taken[0])
    if policy is not None:
        terms = [("deductible", policy.deductible), ("limit", policy.limit)]
        terms += [(f"sublimit:{family}", term) for family, term in sorted(policy.sublimits.items())]
        if policy.waiting_period_hours is not None:
            terms.append(("waiting_period_hours", policy.waiting_period_hours))
        for role, term in terms:
            read_by.setdefault(term.parameter_id, []).append(f"policy.{role}")

    def parameter(row: FinancialParameter) -> dict:
        parent = (
            {"scenario": str(scenario.uuid)}
            if row.scenario_id is not None
            else {"parameter_set": {"set_key": version.set_key, "version": version.version}}
        )
        return {
            "uuid": str(row.uuid),
            "name": row.name,
            "parent": parent,
            "unit": row.unit,
            "currency": row.currency or None,
            **({"low": None, "base": None, "high": None, "withheld": restricted[row.name]}
               if row.name in restricted else {"low": row.low, "base": row.base, "high": row.high}),
            "source_type": row.source_type,
            "evidence_ref": row.evidence_ref,
            "effective_date": row.effective_date.isoformat(),
            "fresh_until": row.fresh_until.isoformat() if row.fresh_until else None,
            "distribution": row.distribution,
            "derived_from": [by_uuid[u].name if u in by_uuid else u for u in row.derived_from],
            "read_by": sorted(read_by.get(str(row.uuid), [])),
        }

    results = []
    # The scenario's own runs: a residual run (section 28) is the ROI route's.
    for result in SimulationResult.objects.exposure_runs().filter(scenario=scenario).order_by("id"):
        card = FinancialValidityCard.objects.filter(simulation=result).first()
        receipt = FinancialExposureReceipt.objects.filter(simulation=result).first()
        results.append(
            {
                "uuid": str(result.uuid),
                "seed": result.seed,
                "draws": result.draws,
                "severe_percentile": result.severe_percentile,
                "status": result.status,
                "refusal_code": result.refusal_code or None,
                "recorded_at": result.recorded_at.isoformat(),
                "grade": verified_grade(card, result),
                "card_verified": None if card is None else verified_grade(card, result) is not None,
                "card_digest": None if card is None else card.card_digest,
                "charts": SimulationCharts.objects.filter(simulation=result).exists(),
                "receipt_id": None if receipt is None else receipt.receipt_id,
                # Current or stale, and why (E6, section 34): a refused run is not assessed.
                "freshness": stale_reason(result)[2],
            }
        )
    effects = [
        {
            "effect_key": effect.effect_key,
            "origin": effect.origin,
            "observed_effect": effect.observed_effect or None,
            "observation": effect.observation or None,
            "spine_effect": effect.spine_effect or None,
            "asset": effect.asset,
            "loss_event": LossEvent.objects.get(pk=effect.loss_event_id).event_key,
        }
        for effect in CausalEffect.objects.filter(scenario=scenario).order_by("effect_key", "id")
    ]
    findings = [
        {"finding": link.finding, "effect_key": CausalEffect.objects.get(pk=link.effect_id).effect_key,
         "role": link.role}
        for link in EffectFinding.objects.filter(effect__scenario=scenario).order_by("finding", "id")
    ]
    frequency = next((row.name for row in rows if row.name == "frequency"), None)
    return {
        "schema": SCENARIO_SCHEMA,
        "scenario": _scenario_part(scenario, deployment_uuid),
        "build": _build_part(build),
        "parameters": [parameter(row) for row in rows],
        "frequency": frequency,
        "validity": {
            "simulations": results,
            "statement": "each simulation result with the grade its Validity Card's document states, where the card "
            "verifies; a result with none, or with one that does not verify, is not graded; and whether it is current "
            "or stale, and why",
        },
        "evidence": {
            "spine": spine_evidence(scenario),
            "effects": effects,
            "findings": findings,
            "statement": "SPINE ids only: the evidence itself is SPINE's, never copied here",
        },
    }


# ------------------------------------------------------------------ the deployment's scenarios


def templates_of(scenarios) -> dict[int, list[dict]]:
    """Each of ``scenarios``' templates, as its causal effects record them (the id and
    version each effect was assigned to, section 24.3), by scenario id: one read for
    the whole page. A version with no effect (one not built) has none."""
    found: dict[int, list[dict]] = {}
    rows = (
        CausalEffect.objects.filter(scenario_id__in=[scenario.pk for scenario in scenarios])
        .values_list("scenario_id", "template_id", "template_version")
        .order_by("scenario_id", "template_id", "template_version")
        .distinct()
    )
    for scenario_id, template_id, version in rows:
        found.setdefault(scenario_id, []).append({"template_id": template_id, "version": version})
    return found


def scenario_entry(scenario: FinancialScenario, templates: list[dict], now=None) -> dict:
    """One line of a deployment's scenario list (section 30): the version, its
    ``templates``, its latest EXPOSURE run's status (:func:`latest_exposure_run`: a
    residual run is never listed) and that run's standing under the banner rule --
    the grade, the banner, ``excluded_from_totals`` and why -- as the events route
    serves it (:func:`standing`), and its ``freshness`` (E6): current or stale, and
    each reason's code and dependency. Reads rows, hashes them and runs nothing else."""
    result = latest_exposure_run(scenario)
    standing, freshness = _standing_and_freshness(scenario, result, now)
    return {
        "uuid": str(scenario.uuid),
        "title": scenario.title,
        "recorded_at": scenario.recorded_at.isoformat(),
        "supersedes": None if scenario.supersedes_id is None else str(scenario.supersedes.uuid),
        "templates": templates,
        "latest_exposure_run": None
        if result is None
        else {
            "uuid": str(result.uuid),
            "status": result.status,
            "refusal_code": result.refusal_code or None,
            "recorded_at": result.recorded_at.isoformat(),
        },
        **standing,
        "freshness": freshness,
    }


__all__ = [
    "FIGURES",
    "GRADES_FOR_TOTALS",
    "INTEGRITY_CHECKS",
    "MAC_CHECKS",
    "LIMITATIONS",
    "LINES",
    "NO_CONVERSION",
    "NO_RESULT",
    "REPORT_SCHEMA",
    "REPORT_SCHEMAS",
    "RECEIPT_CHECKS",
    "REPORT_SCHEMA_V1",
    "SCENARIO_SCHEMA",
    "STALE_BANNER",
    "STORED_ROW_UNVERIFIED",
    "UNKNOWN",
    "UNKNOWN_BANNER",
    "VALUATION_FROM_BUILD",
    "VALUATION_FROM_INPUTS",
    "banner_reason",
    "build_report",
    "canonical_bytes",
    "card_digest_failures",
    "integrity_checks",
    "result_digest_failures",
    "digest_of",
    "latest_exposure_run",
    "may_be_totalled",
    "scenario_document",
    "scenario_entry",
    "receipt_binds",
    "stands",
    "served_snapshots",
    "stale_reason",
    "standing",
    "stored_row_failures",
    "templates_of",
    "verified_grade",
    "verifies",
]
