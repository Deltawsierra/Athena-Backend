"""The scenario endpoints and the report (MVP step 6; ``docs/economics/spec-v1.md``,
section 27).

Mounted under ``/api/assurance/`` by :mod:`assurance.urls`, GUARDED, in a guard of
its own: a fault here leaves its routes unserved and nothing else -- not the
parameter-set or builder routes, not the URLconf, not a stop
(``tests/test_economics_report.py``, ``test_a_report_fault_never_takes_down_a_stop``).

- ``GET deployments/<uuid>/economics/scenarios/<scenario uuid>/``: the scenario
  version, every parameter it reads with its provenance, its validity (each
  simulation result with its grade) and its evidence as SPINE ids, never copies
  (:func:`assurance.economics.report.scenario_document`).
- ``POST deployments/<uuid>/economics/scenarios/<scenario uuid>/simulate/``: run, or
  return, a simulation of the scenario version with a seed and a simulation policy
  (:data:`SIMULATION_POLICIES`) over its source snapshot set (the parameter-set
  version its build names, the build, its own parameters), through
  :mod:`assurance.economics.simulation_service`: IDEMPOTENT, the same inputs return
  the stored result (200) and never run a second; a new one is 201. The result's
  Validity Card (step 8) and chart series are then issued, each once per result; and,
  where the body asks (``"receipt": true``) and the run completed, its Financial
  Exposure Receipt, signed by the engine. A run the engine refuses is recorded as its
  refusal, and served so. ONE deadline bounds the whole request
  (:data:`REQUEST_BUDGET_SECONDS`): the run, the card's analysis and the series share
  it, each given what remains; past it the request is 503 ``time_over_budget``, the
  stage that ran out records nothing, and the same request again issues what is
  missing. It runs only in one of the host's economics run slots
  (:mod:`assurance.economics.capacity`): when none is free it is answered at once,
  503 ``economics_capacity`` with ``Retry-After``, and nothing runs or is recorded.
- ``GET deployments/<uuid>/economics/scenarios/<scenario uuid>/results/``: the report
  JSON of one result (``?simulation=<uuid>``, else the scenario's latest), as
  canonical bytes carrying their own digest (:mod:`assurance.economics.report`), with
  the run's valuation date and its currency bridge (schema v2), answered ``no-store``.

The read routes the dashboard needs (section 30), each answered ``no-store``, its
query read strictly (an unknown key is ``field_unrecognised``, a repeated or
malformed one ``field_malformed``):

- ``GET deployments/<uuid>/economics/scenarios/?page=<n>&page_size=<n>``: the
  deployment's scenario versions in record order, :data:`SCENARIO_PAGE_SIZE` a page
  unless the request names up to :data:`SCENARIO_PAGE_SIZE_MAX`, each with its
  templates, its latest EXPOSURE run's status (a residual run is never listed) and
  that run's grade, banner and ``excluded_from_totals`` (:func:`report.scenario_entry`).
- ``GET deployments/<uuid>/economics/receipts/<receipt id>/``: a Financial Exposure
  Receipt's signed DSSE envelope, as stored, in its canonical spelling, as a download
  (``attachment``, ``nosniff``) with the SHA-256 of the bytes in ``X-Content-SHA256``.
  The receipt id is the one the report and the scenario document name, in its dashed
  form. A receipt of another deployment (tenant) is 404, and so is one of a residual
  run (none exists). Nothing is signed, verified or re-encoded: the reader verifies the
  envelope against the engine's published economics-receipt keys.

Continuous financial assurance (E6, section 34), on the same conventions:

- ``GET deployments/<uuid>/economics/scenarios/<scenario uuid>/freshness/``: one
  run's freshness in full (``?simulation=<uuid>``, else the version's latest exposure
  run): what it was recorded as depending on, current or stale and why, its refresh
  obligations and what superseded it, and what a refresh must refresh now. Every role
  reads; it writes nothing.
- ``GET deployments/<uuid>/economics/assurance/``: every current scenario version's
  latest exposure run, current or stale, and every open refresh obligation. ``POST``
  (admin or analyst) runs the check: each stale current run is recorded with the
  refresh it owes. It runs no Monte Carlo and takes no run slot; it holds no
  transaction while it reads, and inserts each row in a short one of its own.
- ``POST deployments/<uuid>/economics/scenarios/<scenario uuid>/refresh/``: the one
  way a stale run is recomputed, and only when an analyst asks: the stale version is
  rebuilt from its parameter set's current version as of ``as_of`` (today, UTC,
  unless the body names one), superseding it; the rebuilt version is run under the
  body's seed and policy, carded, charted and, where ``"receipt": true``, receipted;
  and the version's open obligations close only when the new run stands. A Monte
  Carlo route: capped (:mod:`.capacity`), one deadline, as the simulate route. A
  version with nothing stale is 409 ``exposure_current`` and runs nothing.

The deployment's economic-exposure report (owner decision 12; section 38), on the same
conventions, READ-ONLY (it records, recomputes, signs and verifies nothing):

- ``GET deployments/<uuid>/economics/exposure-report/?output=html|pdf|json``: the most
  recent approved scenario version's exposure, from one run whose stored rows verify,
  as a document a customer can be handed (:mod:`.exposure_report`); with none, it says
  so and shows no figure. Every gap is named, and a report with one reads
  ``AUDIT_INCOMPLETE``. Every amount of money it shows says what kind of figure it is
  (AT-6, section 38.2): each is held as a ``mythos_core.measures`` measure
  (:mod:`.exposure_measures`), and the report adds no two of them. ``?output=json`` is
  the same document as ``mythos.economics.exposure-report/v1`` (section 38.3), with its own digest.

The receipt route says whether the receipt's run is current, in headers beside the
bytes it serves unchanged (``X-Exposure-Freshness``, ``X-Exposure-Stale-Reasons``,
``X-Exposure-Superseded-By-Run``, ``X-Exposure-Superseded-By-Receipt``); the report,
the list and the events route say it in their banner (:mod:`.report`).

The review and override routes a signed receipt needs (section 28 hardening, T9a and
T1/T4; spec, section 35), each answered ``no-store``:

- ``GET deployments/<uuid>/economics/scenarios/<scenario uuid>/reviews/``: the scenario
  version's reviews, its review status, and the receipt gate as it stands now: whether
  a review is required (``ATHENA_ECONOMICS_RECEIPT_REVIEW``), the review's and the
  overrides' refusal (or none), and the sensitive changes with whether an override in
  force names each.
- ``POST`` the same: a review, ``{"verdict": "approved" | "returned", "note": "..."}``
  (``note`` optional), by an admin or an analyst who authored no version of the
  scenario (``author_reviews_own_scenario``, 403) and, for an approval, whose role was
  not granted by an author, by themselves, or after the version was recorded
  (``approver_role_not_independent``, 403). 201 with the review and the gate.
- ``GET deployments/<uuid>/economics/scenarios/<scenario uuid>/overrides/``: the
  version's sensitive changes (each with the exact ``subject`` an override names) and
  its overrides, each with its approvals, revocations, expiry and standing.
- ``POST`` the same: request an override, ``{"subject": "...", "reason": "..."}``, by an
  admin or an analyst. 201, pending: it is in force only once two others approve it.
- ``POST deployments/<uuid>/economics/overrides/<override uuid>/approve/`` (no body, or
  ``{}``): an approval by an admin or an analyst other than the requester and the
  earlier approver (403 with the rule's code), whose role was not granted by the
  requester, by themselves, or after the request; a revoked or expired override is
  approved no more (409).
- ``POST deployments/<uuid>/economics/overrides/<override uuid>/revoke/`` is NOT served
  here: it is a STOP (review round 1 of #169, H1), in a module of its own
  (:mod:`.revoke_api`) that imports none of this module's dependencies, so a fault in
  the report, the services or the engine never takes it down.

Access is the parameter-set routes' (:mod:`assurance.economics.api`): a signed-in
account; a deployment the caller cannot see, or a scenario or result of another
deployment, is 404; only an admin or an analyst simulates, and a viewer reads. The
body is strict JSON of at most 64 KiB (413 on the declared length, and the parser
never reads past it). While economics cannot read its currency table, a route whose
answer needs the table answers 503 and records nothing: the scenario version, a
simulation, a refresh and the results always, and the exposure report, the freshness
and the assurance routes where what they read needs it. The scenario list, the receipt,
the reviews and the overrides do not check it, and answer without it. A run the engine
cannot make now (it will not import, the time budget, memory) is 503 too, and nothing
is recorded.

None of these routes is a stop, and none reads or writes anything a stop or the
decision reads: each is in ``safety.stops.NOT_STOPS``. The reads hold no lock and open
no transaction: a Stop is answered while one is held open mid-read
(``tests/test_economics_read_routes.py``). This module imports the
simulation, the card, the series and the receipt services only inside a view: nothing
Django loads at start imports them, or numpy.
"""

from __future__ import annotations

import hashlib
import time
import uuid as _uuid
from decimal import Decimal

from django.db import IntegrityError, OperationalError
from django.http import HttpResponse, QueryDict
from django.shortcuts import get_object_or_404
from django.urls import path, reverse
from rest_framework import permissions, status
from rest_framework.exceptions import PermissionDenied, UnsupportedMediaType, ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from ..inert_export import disposition
from . import capacity, report
from .api import (
    MAX_BODY_BYTES,
    BodyTooLarge,
    StrictJSONParser,
    _deployment,
    _may_write,
    _table_unavailable,
)
from .engine import currency as _currency
from .engine import parameter_set as pset
from .engine.money import MoneyRefused
from .engine.parameters import ParameterRefused
from .models import (
    SIMULATION_COMPLETED,
    EconomicsRefused,
    FinancialExposureReceipt,
    FinancialScenario,
    ReviewVerdict,
    ScenarioReview,
    SensitiveOverride,
    SeparationOfDutiesRefused,
    SimulationResult,
)

#: The simulation policies a run is made under: the draws, and the percentile its
#: severe-but-plausible figure is (section 23.12). Named as the owner's
#: specification's scenario request names one (``standard_100k``).
SIMULATION_POLICIES = {
    "standard_100k": {"draws": 100_000, "severe_percentile": Decimal(95)},
    "quick_10k": {"draws": 10_000, "severe_percentile": Decimal(95)},
    "detailed_1m": {"draws": 1_000_000, "severe_percentile": Decimal(95)},
}
DEFAULT_POLICY = "standard_100k"
#: The largest seed: 2^64 - 1 (section 23.3).
MAX_SEED = 2**64 - 1
#: The most digits a seed sent as text may have: 2^64 - 1 has 20. A longer string is
#: refused before it is read as a number (review round 1, LOW-1).
MAX_SEED_DIGITS = 20
#: The one deadline of a simulate request (review round 1, LOW-5): step 7b's run
#: budget, shared by the run, the card's analysis and the series. How many such
#: requests run at once is capped too, without waiting (:mod:`.capacity`).
REQUEST_BUDGET_SECONDS = 120.0
#: The scenario versions a page of the list holds unless the request names another
#: size, and the most it may name (section 30): a larger page is refused, never cut
#: short.
SCENARIO_PAGE_SIZE = 25
SCENARIO_PAGE_SIZE_MAX = 100
#: The most digits a page number or a page size may be written with: a longer one is
#: refused before it is read as a number.
MAX_QUERY_DIGITS = 9
#: What every answer of the read routes the dashboard needs carries (section 30), and
#: the scenario document, a simulation's and a refresh's answer, the report and the ROI
#: document too: a tenant's figures and signed receipts are never kept by a cache on the way.
NO_STORE = "no-store"

_SIMULATE_REQUIRED = frozenset({"seed"})
_SIMULATE_OPTIONAL = frozenset({"policy", "receipt"})
#: A refresh's body: a simulate request's, and the as-of date the version is rebuilt
#: at (E6, section 34.4).
_REFRESH_OPTIONAL = frozenset({"as_of"})


def _refused(code: str, detail: str) -> ValidationError:
    return ValidationError({"code": code, "detail": detail})


def parse_simulate(body) -> tuple[int, str, bool]:
    """``(seed, policy, receipt)`` read exactly from a simulate request, or refused:
    the seed a whole number from 0 to 2^64 - 1, as a JSON integer or as decimal
    digits (``seed_malformed``); the policy one of :data:`SIMULATION_POLICIES`
    (``policy_unrecognised``); ``receipt`` true or false."""
    try:
        body = pset._object(body, "body", _SIMULATE_REQUIRED, _SIMULATE_OPTIONAL)
    except ParameterRefused as refused:
        raise _refused(refused.code, refused.detail) from None
    seed = body["seed"]
    if (
        isinstance(seed, str)
        and len(seed) <= MAX_SEED_DIGITS
        and seed.isascii()
        and seed.isdigit()
        and (seed == "0" or not seed.startswith("0"))
    ):
        try:
            seed = int(seed)
        except ValueError:
            raise _refused("seed_malformed", "seed is not a whole number") from None
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= MAX_SEED:
        raise _refused("seed_malformed", "seed is a whole number from 0 to 2^64 - 1, as an integer or its digits")
    policy = body.get("policy", DEFAULT_POLICY)
    if not isinstance(policy, str) or policy not in SIMULATION_POLICIES:
        raise _refused("policy_unrecognised", f"policy is one of {sorted(SIMULATION_POLICIES)}")
    receipt = body.get("receipt", False)
    if not isinstance(receipt, bool):
        raise _refused("field_malformed", "receipt is true or false")
    return seed, policy, receipt


def parse_refresh(body, today) -> tuple[int, str, bool, object]:
    """``(seed, policy, receipt, as_of)`` read exactly from a refresh request: a
    simulate request's fields (:func:`parse_simulate`) and ``as_of``, a ``YYYY-MM-DD``
    date no later than ``today`` (default ``today``)."""
    if not isinstance(body, dict):
        raise _refused("field_malformed", "body is not an object")
    as_of = today
    if "as_of" in body:
        try:
            as_of = pset._date(body["as_of"], "as_of")
        except MoneyRefused as refused:
            raise _refused(refused.code, refused.detail) from None
        if as_of > today:
            raise _refused("field_malformed", "as_of is a date no later than today (UTC)")
    seed, policy, receipt = parse_simulate({key: value for key, value in body.items() if key not in _REFRESH_OPTIONAL})
    return seed, policy, receipt, as_of


def _scenario(deployment, scenario_uuid) -> FinancialScenario:
    return get_object_or_404(FinancialScenario.objects.filter(deployment=deployment), uuid=scenario_uuid)


def _engine_keyring():
    """The ReceiptKeyring of the engine's published economics-receipt keys, or the
    reason there is none (section 26.5): never raises. The reason is the error's type
    and, where it has one, its HTTP status, never its text, which may carry the
    engine's response body or its host (review round 1, LOW-2), as the signer's path
    reports it."""
    from . import receipt_service

    try:
        return receipt_service.engine_keyring(), ""
    except Exception as error:  # noqa: BLE001 - no keyring is a returned refusal: the receipt is not issued
        status = getattr(error, "status", None)
        return None, type(error).__name__ + ("" if status is None else f" (status {status})")


def _overrun(stage: str) -> dict:
    return {
        "code": "time_over_budget",
        "detail": f"the request's {REQUEST_BUDGET_SECONDS:g} s ran out before {stage}: nothing more was recorded; send "
        "the same request again to issue what is missing",
    }


def _issued(row, outcome, describe) -> dict:
    """What an issue gave: its ``row``, described, or the ``outcome``'s failure code."""
    if row is None:
        return {"issued": False, "code": outcome.code, "detail": outcome.detail}
    return {"issued": True, "created": outcome.created, **describe(row)}


class _NoStoreView(APIView):
    """Every answer, a refusal included, carries ``Cache-Control: no-store``."""

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response["Cache-Control"] = NO_STORE
        return response


class ScenarioView(_NoStoreView):
    """One scenario version: its parameters with provenance, validity and evidence."""

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        found = _scenario(deployment, scenario)
        from .models import EconomicsRefused

        try:
            served = report.scenario_document(found)
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except EconomicsRefused as refused:
            # A stored row that no longer holds (a figure's normalization record, section
            # 36) is refused, never served.
            return Response({"code": refused.code, "detail": refused.detail}, status=status.HTTP_409_CONFLICT)
        return Response({"deployment": str(deployment.uuid), **served})


class ScenarioSimulateView(_NoStoreView):
    """Run, or return, a simulation of one scenario version."""

    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [StrictJSONParser]

    @capacity.capped
    def post(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        if not _may_write(request.user):
            raise PermissionDenied("Simulating a scenario requires an admin or analyst role.")
        found = _scenario(deployment, scenario)
        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise ValidationError({"detail": "Content-Length is not a number"}) from None
        if declared > MAX_BODY_BYTES:
            raise BodyTooLarge()
        body = request.data
        if isinstance(body, QueryDict):
            raise UnsupportedMediaType(request.content_type)
        seed, policy_name, want_receipt = parse_simulate(body)
        policy = SIMULATION_POLICIES[policy_name]
        from . import charts_service, receipt_service, simulation_service, tail_service, validity_service

        deadline = time.monotonic() + REQUEST_BUDGET_SECONDS

        def remaining() -> float:
            return deadline - time.monotonic()

        try:
            # Checked before anything runs: a run needs the table, and the service would
            # otherwise return its absence as a fault.
            _currency.require_pinned()
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        outcome = simulation_service.simulate_scenario(
            found, seed=seed, draws=policy["draws"], severe_percentile=policy["severe_percentile"],
            time_budget=remaining(),
        )
        if outcome.result is None:
            unavailable = outcome.code in simulation_service.UNRECORDED
            return Response(
                {"code": outcome.code, "detail": outcome.detail, "recorded": False},
                status=status.HTTP_503_SERVICE_UNAVAILABLE if unavailable else status.HTTP_400_BAD_REQUEST,
            )
        result = outcome.result
        # The card's analysis and the series share what remains of the one deadline; a
        # stage with nothing left is not started.
        card = (validity_service.issue_card(result, time_budget=remaining()) if remaining() > 0
                else validity_service.CardOutcome(None, False, **_overrun("the Validity Card")))
        charts = (charts_service.issue_charts(result, time_budget=remaining()) if remaining() > 0
                  else charts_service.ChartsOutcome(None, False, **_overrun("the chart series")))
        overrun = "time_over_budget" in (card.code, charts.code)
        if not want_receipt:
            receipt_part = {"issued": False, "code": None, "detail": "not asked: send \"receipt\": true to sign one"}
        elif result.status != SIMULATION_COMPLETED:
            # A refused run has no figures to sign: the engine's keyring is not fetched.
            receipt_part = {"issued": False, "code": "result_not_completed",
                            "detail": "a refused run has no figures to sign"}
        elif overrun:
            receipt_part = {"issued": False, **_overrun("the receipt")}
        else:
            keyring, why = _engine_keyring()
            receipt = (
                receipt_service.issue_receipt(result, keyring=keyring)
                if keyring is not None
                else receipt_service.ReceiptOutcome(None, False, "keyring_unavailable", why)
            )
            receipt_part = _issued(
                receipt.receipt, receipt, lambda row: {"receipt_id": row.receipt_id, "key_id": row.key_id}
            )
        # Last, and never a reason for a refusal: where nothing is left of the deadline it is
        # not computed, and the answer and the report say so.
        reading = (tail_service.issue_reading(result, time_budget=remaining()) if remaining() > 0
                   else charts_service.ChartsOutcome(None, False, **_overrun("the other shapes of the tail")))
        snapshots = report.served_snapshots(found)
        results_url = reverse("deployment-economics-scenario-results", kwargs={"uuid": deployment.uuid,
                                                                              "scenario": found.uuid})
        served = {
            "deployment": str(deployment.uuid),
            "scenario": str(found.uuid),
            "created": outcome.created,
            "policy": {"name": policy_name, "draws": policy["draws"],
                       "severe_percentile": str(policy["severe_percentile"])},
            "simulation": {
                "uuid": str(result.uuid),
                "status": result.status,
                "seed": result.seed,
                "draws": result.draws,
                "severe_percentile": result.severe_percentile,
                "input_digest": result.input_digest,
                "result_digest": result.result_digest or None,
                "refusal": None if not result.refusal_code
                else {"code": result.refusal_code, "detail": result.refusal_detail},
            },
            "source_snapshots": snapshots,
            "validity_card": _issued(card.card, card, lambda row: {"grade": report.verified_grade(row, result),
                                                                   "digest": row.card_digest}),
            "charts": _issued(charts.charts, charts, lambda row: {"digest": row.charts_digest}),
            "tail_shapes": _issued(reading.charts, reading, lambda row: {"digest": row.content_digest}),
            "receipt": receipt_part,
            "report": f"{results_url}?simulation={result.uuid}",
        }
        if overrun:
            # The one deadline ran out: what was not issued is recorded nowhere, and the
            # same request again returns the stored result and issues it.
            return Response(
                {
                    **served,
                    "code": "time_over_budget",
                    "detail": f"the request's {REQUEST_BUDGET_SECONDS:g} s ran out: the result is recorded, and what "
                    "was not issued is recorded nowhere; send the same request again to issue it",
                },
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        return Response(served, status=status.HTTP_201_CREATED if outcome.created else status.HTTP_200_OK)


class ScenarioResultsView(APIView):
    """The report JSON of one of a scenario version's simulation results."""

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        found = _scenario(deployment, scenario)
        # The scenario's own runs only: a residual run under a remediation option is
        # never the scenario's exposure, and is served by the ROI route (section 28).
        results = SimulationResult.objects.exposure_runs().filter(scenario=found, deployment=deployment)
        named = request.query_params.get("simulation")
        if named is not None:
            try:
                wanted = _uuid.UUID(named)
            except ValueError:
                raise _refused("field_malformed", "simulation is a result's uuid") from None
            result = get_object_or_404(results, uuid=wanted)
        else:
            result = results.order_by("-id").first()
            if result is None:
                return Response(
                    {"detail": "The scenario has no simulation result: simulate it first."},
                    status=status.HTTP_404_NOT_FOUND,
                )
        try:
            body = report.canonical_bytes(report.build_report(result))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        return HttpResponse(body, content_type="application/json", headers={"Cache-Control": NO_STORE})


# ------------------------------------------------------------------ the read routes the dashboard needs


def _strict_query(request, allowed: tuple[str, ...]) -> dict[str, str]:
    """The query string read strictly (section 30): only the keys ``allowed``
    (``field_unrecognised`` otherwise), each given once (``field_malformed``)."""
    query = request.query_params
    unknown = sorted(set(query) - set(allowed))
    if unknown:
        raise _refused("field_unrecognised", f"query: {unknown}: this route reads only {list(allowed)}")
    for key in query:
        if len(query.getlist(key)) != 1:
            raise _refused("field_malformed", f"{key} is given once")
    return {key: query[key] for key in query}


def _whole(query: dict[str, str], key: str, default: int, most: int) -> int:
    """``query[key]`` read as a whole number from 1 to ``most``: ASCII digits, no sign
    and no leading zero, at most :data:`MAX_QUERY_DIGITS` of them; ``default`` where
    the key is absent; refused otherwise (``field_malformed``)."""
    text = query.get(key)
    if text is None:
        return default
    if (
        0 < len(text) <= MAX_QUERY_DIGITS
        and text.isascii()
        and text.isdigit()
        and not text.startswith("0")
        and int(text) <= most
    ):
        return int(text)
    raise _refused("field_malformed", f"{key} is a whole number from 1 to {most}")


class ScenarioListView(APIView):
    """A deployment's scenario versions, a page at a time, each with its templates and
    its latest exposure run's status, grade and exclusion from totals."""

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        query = _strict_query(request, ("page", "page_size"))
        size = _whole(query, "page_size", SCENARIO_PAGE_SIZE, SCENARIO_PAGE_SIZE_MAX)
        page = _whole(query, "page", 1, 10**MAX_QUERY_DIGITS - 1)
        versions = FinancialScenario.objects.filter(deployment=deployment)
        count = versions.count()
        start = (page - 1) * size
        rows = list(versions.select_related("supersedes").order_by("id")[start:start + size])
        templates = report.templates_of(rows)
        from . import continuous_service

        # What holds now, read once for the page (E6): each entry's freshness reads it.
        now = continuous_service.Now(deployment.pk)
        pages = -(-count // size)
        response = Response(
            {
                "deployment": str(deployment.uuid),
                "count": count,
                "page": page,
                "page_size": size,
                "pages": pages,
                "previous": page - 1 if page > 1 else None,
                "next": page + 1 if page < pages else None,
                "scenarios": [report.scenario_entry(row, templates.get(row.pk, []), now=now) for row in rows],
                "statement": "every scenario version of the deployment, in record order; each with its latest "
                "exposure run (a residual run under a remediation option is never one) and that run's standing under "
                "the report's banner rule, current or stale",
            }
        )
        response["Cache-Control"] = NO_STORE
        return response


class ReceiptView(APIView):
    """A Financial Exposure Receipt's signed DSSE envelope, as stored, as a download."""

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request, uuid, receipt):
        deployment = _deployment(request, uuid)
        _strict_query(request, ())
        # The tenant's own receipt, of a scenario's own run: a residual run is never
        # receipted (the service and the row refuse one), and is never served as one.
        row = (
            FinancialExposureReceipt.objects.filter(
                deployment=deployment, receipt_id=receipt.hex, simulation__remediation__isnull=True
            )
            .order_by("id")
            .first()
        )
        if row is None:
            return Response({"detail": "The deployment has no such receipt."}, status=status.HTTP_404_NOT_FOUND)
        # The envelope the signer returned and the row stores, in its one canonical
        # spelling: nothing is signed, verified or re-encoded here.
        body = report.canonical_bytes(row.envelope)
        response = HttpResponse(body, content_type="application/json")
        response["X-Content-Type-Options"] = "nosniff"
        response["Content-Disposition"] = disposition(f"financial-exposure-receipt-{row.receipt_id}", "json")
        response["X-Content-SHA256"] = "sha256:" + hashlib.sha256(body).hexdigest()
        response["Cache-Control"] = NO_STORE
        # Whether its run is current (E6): beside the signed bytes, never in them.
        from . import continuous_service

        for name, value in continuous_service.receipt_headers(row).items():
            response[name] = value
        return response


class ExposureReportView(APIView):
    """The deployment's economic-exposure report, as HTML, PDF or JSON (section 38)."""

    permission_classes = [permissions.IsAuthenticated]
    #: The document is chosen by ``?output=``, never by the Accept header.
    OUTPUTS = ("html", "pdf", "json")

    def perform_content_negotiation(self, request, force=False):
        return super().perform_content_negotiation(request, force=True)

    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        output = _strict_query(request, ("output",)).get("output", "html")
        if output not in self.OUTPUTS:
            raise _refused("field_malformed", f"output is one of {list(self.OUTPUTS)}")
        from . import exposure_report

        try:
            served = exposure_report.document(deployment)
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        if output == "json":
            response = HttpResponse(report.canonical_bytes(exposure_report.json_document(served)),
                                    content_type="application/json")
        elif output == "pdf":
            response = HttpResponse(exposure_report.render_pdf(served), content_type="application/pdf")
            response["Content-Disposition"] = disposition(f"economic-exposure-{deployment.uuid}", "pdf")
        else:
            response = HttpResponse(exposure_report.render_html(served), content_type="text/html; charset=utf-8")
            response["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
        response["X-Content-Type-Options"] = "nosniff"
        response["Cache-Control"] = NO_STORE
        return response


# ------------------------------------------------------------------ continuous financial assurance (E6)

#: The receipt refusals that wait on a person (spec, section 35: the review gate and
#: the override gate) or on the owner (the row key, section 35.9). A refresh whose
#: receipt one of them holds back leaves the obligations open, for the receipt that
#: will close them.
_RECEIPT_GATES = frozenset({"scenario_not_reviewed", "material_change_unapproved", "row_key_unavailable"})


class ScenarioFreshnessView(APIView):
    """One run's freshness in full: its dependency map, its state and reasons, its
    obligations and what superseded it."""

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        found = _scenario(deployment, scenario)
        query = _strict_query(request, ("simulation",))
        from . import continuous_service

        result = None
        if "simulation" in query:
            try:
                wanted = _uuid.UUID(query["simulation"])
            except ValueError:
                raise _refused("field_malformed", "simulation is a result's uuid") from None
            result = get_object_or_404(
                SimulationResult.objects.exposure_runs().filter(scenario=found, deployment=deployment), uuid=wanted
            )
        try:
            served = continuous_service.scenario_freshness(found, result)
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        response = Response({"deployment": str(deployment.uuid), **served})
        response["Cache-Control"] = NO_STORE
        return response


class AssuranceView(APIView):
    """The deployment's exposure, current or stale (GET), and the check that records
    each stale run with the refresh it owes (POST). Runs no Monte Carlo."""

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        _strict_query(request, ())
        from . import continuous_service

        try:
            served = continuous_service.overview(deployment)
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        response = Response(served)
        response["Cache-Control"] = NO_STORE
        return response

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        if not _may_write(request.user):
            raise PermissionDenied("Checking the deployment's exposure requires an admin or analyst role.")
        _strict_query(request, ())
        from . import continuous_service

        try:
            served = continuous_service.check(deployment)
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        response = Response({"deployment": str(deployment.uuid), **served})
        response["Cache-Control"] = NO_STORE
        return response


class ScenarioRefreshView(_NoStoreView):
    """Refresh a stale scenario version: rebuild, run, card and receipt it, and close
    its obligations once the new run stands."""

    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [StrictJSONParser]

    @capacity.capped
    def post(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        if not _may_write(request.user):
            raise PermissionDenied("Refreshing a scenario requires an admin or analyst role.")
        found = _scenario(deployment, scenario)
        # Everything a refresh takes is in its body: a query key is refused, never ignored.
        _strict_query(request, ())
        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise ValidationError({"detail": "Content-Length is not a number"}) from None
        if declared > MAX_BODY_BYTES:
            raise BodyTooLarge()
        body = request.data
        if isinstance(body, QueryDict):
            raise UnsupportedMediaType(request.content_type)
        from django.db import IntegrityError

        from . import (
            builder, charts_service, continuous_service, receipt_service, simulation_service, tail_service, validity_service,
        )
        from .api import _engine_unavailable
        from .engine.parameter_set import ProbabilisticEngineUnavailable
        from .models import EconomicsRefused

        seed, policy_name, want_receipt, as_of = parse_refresh(body, continuous_service._today())
        policy = SIMULATION_POLICIES[policy_name]
        deadline = time.monotonic() + REQUEST_BUDGET_SECONDS

        def remaining() -> float:
            return deadline - time.monotonic()

        try:
            _currency.require_pinned()
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        try:
            prepared = continuous_service.prepare_refresh(found, as_of=as_of)
        except continuous_service.RefreshRefused as refused:
            return Response({"code": refused.code, "detail": refused.detail, "recorded": False},
                            status=refused.status)

        def superseded_meanwhile():
            """Another refresh, or a build, superseded the version at the same moment:
            one successor per version (the scenario table's constraint)."""
            later = FinancialScenario.objects.filter(supersedes=found).first()
            if later is None:
                return None
            return Response(
                {"code": "scenario_superseded", "recorded": False,
                 "detail": f"scenario version {later.uuid} superseded this one at the same moment: refresh it"},
                status=status.HTTP_409_CONFLICT,
            )

        closing = prepared.mode == "close"
        created = False
        if closing:
            # The version's latest run is current and obligations of its line are open:
            # issue what is missing and close what it can. Nothing is run again.
            rebuilt, rebuilt_part, result = found, None, prepared.stale
        else:
            try:
                rebuilt, rebuilt_now = builder.build(deployment, prepared.body, author=request.user)
            except (EconomicsRefused, MoneyRefused) as refused:
                raced = superseded_meanwhile()
                if raced is not None:
                    return raced
                raise _refused(refused.code, refused.detail or str(refused)) from None
            except IntegrityError:
                raced = superseded_meanwhile()
                if raced is not None:
                    return raced
                return Response(
                    {"detail": "A build of the same inputs was recorded at the same moment; send the refresh again."},
                    status=status.HTTP_409_CONFLICT,
                )
            except _currency.CurrencyTableInvalid:
                return _table_unavailable()
            except ProbabilisticEngineUnavailable:
                return _engine_unavailable()
            outcome = simulation_service.simulate_scenario(
                rebuilt, seed=seed, draws=policy["draws"], severe_percentile=policy["severe_percentile"],
                time_budget=remaining(),
            )
            rebuilt_part = {"scenario": str(rebuilt.uuid), "created": rebuilt_now,
                            "supersedes": None if rebuilt.supersedes_id is None else str(rebuilt.supersedes.uuid)}
            if outcome.result is None:
                unavailable = outcome.code in simulation_service.UNRECORDED
                return Response(
                    {"code": outcome.code, "detail": outcome.detail, "recorded": False, "rebuilt": rebuilt_part},
                    status=status.HTTP_503_SERVICE_UNAVAILABLE if unavailable else status.HTTP_400_BAD_REQUEST,
                )
            result, created = outcome.result, outcome.created
            if prepared.stale is not None and result.pk == prepared.stale.pk:
                return Response(
                    {"code": "refresh_same_run", "recorded": False, "rebuilt": rebuilt_part,
                     "detail": "the rebuild and the run are the latest run's own (nothing it is built from moved, and "
                     "the seed is the same): send another seed or as_of"},
                    status=status.HTTP_409_CONFLICT,
                )
        card = (validity_service.issue_card(result, time_budget=remaining()) if remaining() > 0
                else validity_service.CardOutcome(None, False, **_overrun("the Validity Card")))
        charts = (charts_service.issue_charts(result, time_budget=remaining()) if remaining() > 0
                  else charts_service.ChartsOutcome(None, False, **_overrun("the chart series")))
        overrun = "time_over_budget" in (card.code, charts.code)
        receipt_row = None
        if not want_receipt:
            receipt_part = {"issued": False, "code": None, "detail": "not asked: send \"receipt\": true to sign one"}
        elif result.status != SIMULATION_COMPLETED:
            receipt_part = {"issued": False, "code": "result_not_completed",
                            "detail": "a refused run has no figures to sign"}
        elif overrun:
            receipt_part = {"issued": False, **_overrun("the receipt")}
        else:
            keyring, why = _engine_keyring()
            receipt = (
                receipt_service.issue_receipt(result, keyring=keyring)
                if keyring is not None
                else receipt_service.ReceiptOutcome(None, False, "keyring_unavailable", why)
            )
            receipt_row = receipt.receipt
            receipt_part = _issued(
                receipt.receipt, receipt, lambda row: {"receipt_id": row.receipt_id, "key_id": row.key_id}
            )
        # Last, and never a reason for a refusal: where nothing is left of the deadline it is
        # not computed, and the answer and the report say so.
        reading = (tail_service.issue_reading(result, time_budget=remaining()) if remaining() > 0
                   else charts_service.ChartsOutcome(None, False, **_overrun("the other shapes of the tail")))
        if result.status != SIMULATION_COMPLETED:
            closures, why_open = [], (
                f"the new run was refused ({result.refusal_code}): it has no figures; record a parameter-set version "
                f"the engine accepts, then refresh scenario version {rebuilt.uuid}"
            )
        elif overrun:
            closures, why_open = [], "the request's deadline ran out before the new run was carded"
        elif want_receipt and receipt_row is None and receipt_part.get("code") in _RECEIPT_GATES:
            # The receipt asked for waits on a person (spec, section 35): the rebuilt
            # version is reviewed, and any material change approved, first. The
            # obligations stay open so the receipt that supersedes the old one is the
            # one they close with; the same refresh of the rebuilt version then issues
            # it and closes them, running nothing again.
            waits_on = (
                "the service's row key (ATHENA_ECONOMICS_ROW_KEY; once it is set, bind the rows recorded without it: "
                "manage.py bind_economics_rows)"
                if receipt_part["code"] == "row_key_unavailable"
                else f"approval of scenario version {rebuilt.uuid} (POST its reviews/, and an override in force for "
                "each material change)"
            )
            closures, why_open = [], (
                f"the receipt waits on {receipt_part['code']}: {waits_on}; then send the refresh of scenario version "
                f"{rebuilt.uuid} again: it issues the receipt and closes the obligations, and nothing is run again"
            )
        else:
            closures, why_open = continuous_service.close_obligations(
                result, card.card, receipt_row, author=request.user
            )
        still_open = [str(row.uuid) for row in continuous_service.open_obligations(rebuilt)]
        results_url = reverse("deployment-economics-scenario-results", kwargs={"uuid": deployment.uuid,
                                                                              "scenario": rebuilt.uuid})
        served = {
            "deployment": str(deployment.uuid),
            "scenario": str(found.uuid),
            "mode": prepared.mode,
            "stale_simulation": None if prepared.stale is None else str(prepared.stale.uuid),
            "refresh": prepared.obligations[-1].refresh if prepared.obligations else None,
            "rebuilt": rebuilt_part,
            "created": created,
            "policy": {"name": policy_name, "draws": policy["draws"],
                       "severe_percentile": str(policy["severe_percentile"])},
            "simulation": {
                "uuid": str(result.uuid),
                "status": result.status,
                "seed": result.seed,
                "draws": result.draws,
                "input_digest": result.input_digest,
                "result_digest": result.result_digest or None,
                "refusal": None if not result.refusal_code
                else {"code": result.refusal_code, "detail": result.refusal_detail},
            },
            "validity_card": _issued(card.card, card, lambda row: {"grade": report.verified_grade(row, result),
                                                                   "digest": row.card_digest}),
            "charts": _issued(charts.charts, charts, lambda row: {"digest": row.charts_digest}),
            "tail_shapes": _issued(reading.charts, reading, lambda row: {"digest": row.content_digest}),
            "receipt": receipt_part,
            "obligations": {
                "closed": [continuous_service.closure_document(row) for row in closures],
                "open": still_open,
                "why_open": None if not still_open else why_open,
            },
            "report": f"{results_url}?simulation={result.uuid}",
        }
        if overrun:
            again = ("send this refresh again" if closing
                     else f"send a refresh of scenario version {rebuilt.uuid}, the version this one rebuilt")
            return Response(
                {**served, "code": "time_over_budget",
                 "detail": f"the request's {REQUEST_BUDGET_SECONDS:g} s ran out: the run is recorded, and what was not "
                 f"issued is recorded nowhere; {again}: it issues what is missing and closes the obligations once the "
                 "run stands, and nothing is run again"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        return Response(served, status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)


# ------------------------------------------------------------------ the review and override routes (section 35)

#: The fields a review is posted with, and a request for an override.
_REVIEW_REQUIRED, _REVIEW_OPTIONAL = frozenset({"verdict"}), frozenset({"note"})
_OVERRIDE_FIELDS = frozenset({"subject", "reason"})
#: How long a caller waits before sending a write again that met a lock.
REVIEW_RETRY_AFTER_SECONDS = 1


def _body(request) -> dict:
    """The JSON object a review or override route was sent: read strictly, at most
    :data:`MAX_BODY_BYTES` (413 on the declared length); none reads as ``{}``."""
    try:
        declared = int(request.META.get("CONTENT_LENGTH") or 0)
    except ValueError:
        raise ValidationError({"detail": "Content-Length is not a number"}) from None
    if declared > MAX_BODY_BYTES:
        raise BodyTooLarge()
    body = request.data
    if isinstance(body, QueryDict):
        if body:
            raise UnsupportedMediaType(request.content_type)
        return {}
    if not isinstance(body, dict):
        raise _refused("field_malformed", "send a JSON object")
    return body


def _fields(body: dict, required: frozenset, optional: frozenset = frozenset()) -> dict:
    unknown = sorted(set(body) - required - optional)
    if unknown:
        raise _refused("field_unrecognised", f"{unknown}: this route reads only {sorted(required | optional)}")
    missing = sorted(required - set(body))
    if missing:
        raise _refused("field_missing", f"{missing}")
    for name, value in body.items():
        if not isinstance(value, str):
            raise _refused("field_malformed", f"{name} is text")
    return body


def _writer(request) -> None:
    if not _may_write(request.user):
        raise PermissionDenied("Reviews and overrides are written by an admin or an analyst.")


def _separation(refused: EconomicsRefused) -> Response:
    """A separation-of-duties refusal is the person's (403); a revoked or expired
    override is a state (409); anything else the body's (400)."""
    if refused.code in ("override_revoked", "override_expired"):
        code = status.HTTP_409_CONFLICT
    elif isinstance(refused, SeparationOfDutiesRefused):
        code = status.HTTP_403_FORBIDDEN
    else:
        code = status.HTTP_400_BAD_REQUEST
    return Response({"code": refused.code, "detail": refused.detail or str(refused)}, status=code)


def _busy() -> Response:
    """A write that met a lock it could not get: nothing was written."""
    return Response(
        {"code": "economics_busy", "detail": "The database was busy and nothing was recorded; send it again."},
        status=status.HTTP_503_SERVICE_UNAVAILABLE,
        headers={"Retry-After": str(REVIEW_RETRY_AFTER_SECONDS)},
    )


def _no_store(response: Response) -> Response:
    response["Cache-Control"] = NO_STORE
    return response


def _review(row: ScenarioReview) -> dict:
    return {
        "uuid": str(row.uuid),
        "reviewer": row.reviewer_username or None,
        "verdict": row.verdict,
        "note": row.note,
        "reviewed_at": row.reviewed_at.isoformat(),
    }


def _override(row: SensitiveOverride) -> dict:
    standing = SensitiveOverride.standing_refusal(row.pk)
    return {
        "uuid": str(row.uuid),
        "subject": row.subject,
        "reason": row.reason,
        "requested_by": row.requested_by_username or None,
        "requested_at": row.requested_at.isoformat(),
        "expires_at": row.expires_at.isoformat(),
        "approvals": [
            {"approver": a.approver_username or None, "approved_at": a.approved_at.isoformat()}
            for a in row.approvals.order_by("id")
        ],
        "revocations": [
            {"revoked_by": r.revoked_by_username or None, "revoked_at": r.revoked_at.isoformat(), "reason": r.reason}
            for r in row.revocations.order_by("id")
        ],
        "in_force": standing is None,
        "not_in_force_because": standing,
    }


def receipt_gate(scenario: FinancialScenario) -> dict:
    """The receipt gate of ``scenario`` as it stands now (spec, section 35)."""
    from . import review_service

    review = review_service.review_refusal(scenario.pk)
    overrides = review_service.override_refusal(scenario.pk)
    approved = review_service.in_force_subjects(scenario.pk)
    return {
        "review": review_service.review_gate(),
        "review_refusal": None if review is None else {"code": review[0], "detail": review[1]},
        "override_refusal": None if overrides is None else {"code": overrides[0], "detail": overrides[1]},
        "sensitive_changes": [
            {**change, "override_in_force": change["subject"] in approved}
            for change in review_service.sensitive_changes(scenario.pk)
        ],
        "satisfied": review is None and overrides is None,
    }


class ScenarioReviewsView(APIView):
    """A scenario version's reviews, and recording the next (spec, section 35)."""

    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [StrictJSONParser]

    def _served(self, deployment, found) -> dict:
        from .builder import review_status

        return {
            "deployment": str(deployment.uuid),
            "scenario": str(found.uuid),
            "review_status": review_status(found),
            "reviews": [_review(row) for row in ScenarioReview.objects.filter(scenario=found).order_by("id")],
            "receipt_gate": receipt_gate(found),
        }

    def get(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        found = _scenario(deployment, scenario)
        return _no_store(Response(self._served(deployment, found)))

    def post(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        _writer(request)
        found = _scenario(deployment, scenario)
        body = _fields(_body(request), _REVIEW_REQUIRED, _REVIEW_OPTIONAL)
        if body["verdict"] not in ReviewVerdict.values:
            raise _refused("code_unrecognised", f"verdict is one of {sorted(ReviewVerdict.values)}")
        try:
            row = ScenarioReview.objects.create(
                scenario=found, reviewer=request.user, verdict=body["verdict"], note=body.get("note", "")
            )
        except EconomicsRefused as refused:
            return _separation(refused)
        except OperationalError:
            return _busy()
        return _no_store(
            Response({**self._served(deployment, found), "review": _review(row)}, status=status.HTTP_201_CREATED)
        )


class ScenarioOverridesView(APIView):
    """A scenario version's sensitive changes and overrides, and requesting one."""

    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [StrictJSONParser]

    def _served(self, deployment, found) -> dict:
        return {
            "deployment": str(deployment.uuid),
            "scenario": str(found.uuid),
            "receipt_gate": receipt_gate(found),
            "overrides": [
                _override(row) for row in SensitiveOverride.objects.filter(scenario=found).order_by("id")
            ],
        }

    def get(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        found = _scenario(deployment, scenario)
        return _no_store(Response(self._served(deployment, found)))

    def post(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        _writer(request)
        found = _scenario(deployment, scenario)
        body = _fields(_body(request), _OVERRIDE_FIELDS)
        try:
            row = SensitiveOverride.objects.create(
                scenario=found, subject=body["subject"], reason=body["reason"], requested_by=request.user
            )
        except EconomicsRefused as refused:
            return _separation(refused)
        except OperationalError:
            return _busy()
        return _no_store(Response({"override": _override(row)}, status=status.HTTP_201_CREATED))


def _visible_override(deployment, override_uuid) -> SensitiveOverride:
    return get_object_or_404(SensitiveOverride.objects.filter(scenario__deployment=deployment), uuid=override_uuid)


class OverrideApproveView(APIView):
    """One approval of a sensitive override."""

    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [StrictJSONParser]

    def post(self, request, uuid, override):
        deployment = _deployment(request, uuid)
        _writer(request)
        found = _visible_override(deployment, override)
        _fields(_body(request), frozenset())
        from .models import OverrideApproval

        try:
            OverrideApproval.objects.create(override=found, approver=request.user)
        except EconomicsRefused as refused:
            return _separation(refused)
        except IntegrityError:
            return Response(
                {"code": "approver_already_approved", "detail": "this person has already approved this override"},
                status=status.HTTP_403_FORBIDDEN,
            )
        except OperationalError:
            return _busy()
        return _no_store(Response({"override": _override(SensitiveOverride.objects.get(pk=found.pk))}))


urlpatterns = [
    path(
        "deployments/<uuid:uuid>/economics/scenarios/",
        ScenarioListView.as_view(),
        name="deployment-economics-scenarios",
    ),
    path(
        "deployments/<uuid:uuid>/economics/receipts/<uuid:receipt>/",
        ReceiptView.as_view(),
        name="deployment-economics-receipt",
    ),
    path(
        "deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/",
        ScenarioView.as_view(),
        name="deployment-economics-scenario",
    ),
    path(
        "deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/simulate/",
        ScenarioSimulateView.as_view(),
        name="deployment-economics-scenario-simulate",
    ),
    path(
        "deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/results/",
        ScenarioResultsView.as_view(),
        name="deployment-economics-scenario-results",
    ),
    path(
        "deployments/<uuid:uuid>/economics/exposure-report/",
        ExposureReportView.as_view(),
        name="deployment-economics-exposure-report",
    ),
    # Continuous financial assurance (E6, section 34).
    path(
        "deployments/<uuid:uuid>/economics/assurance/",
        AssuranceView.as_view(),
        name="deployment-economics-assurance",
    ),
    path(
        "deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/freshness/",
        ScenarioFreshnessView.as_view(),
        name="deployment-economics-scenario-freshness",
    ),
    path(
        "deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/refresh/",
        ScenarioRefreshView.as_view(),
        name="deployment-economics-scenario-refresh",
    ),
    path(
        "deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/reviews/",
        ScenarioReviewsView.as_view(),
        name="deployment-economics-scenario-reviews",
    ),
    path(
        "deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/overrides/",
        ScenarioOverridesView.as_view(),
        name="deployment-economics-scenario-overrides",
    ),
    path(
        "deployments/<uuid:uuid>/economics/overrides/<uuid:override>/approve/",
        OverrideApproveView.as_view(),
        name="deployment-economics-override-approve",
    ),
]
