"""URL routes for the assurance API, mounted under /api/assurance/."""

from __future__ import annotations

import logging

from django.db import transaction
from rest_framework.routers import DefaultRouter

from safety.limit import limited

from .views import (
    AssetViewSet,
    ClaimViewSet,
    DeploymentViewSet,
    FindingViewSet,
    ProviderAssertionViewSet,
    ProviderViewSet,
    RetestRequirementViewSet,
    UnknownViewSet,
)

logger = logging.getLogger(__name__)

# Economic Exposure's route modules (docs/economics/spec-v1.md, sections 2, 19 and 24,
# section 27 for step 6's, section 28 for step 13's, section 29 for step 10's,
# section 33 for the portfolio's and section 39 for what abuse costs): the customer
# parameter-set routes, the scenario builder's, the scenario endpoints with the report,
# the remediation option with its ROI, the data routes (data health, and step 12's
# normalization, section 12.9), the portfolio's, the abuse-costs route and the reading
# desk's with the collection of incidents and the watches (assurance.economics.reading), none of them a stop. Each is imported GUARDED,
# in a guard of its own. This module is the root URLconf's, and an import that
# raised here would take the URLconf down, and every
# route with it: the scan's Stop, every other stop, and the URL check
# `manage.py check` and `deliver_owed_stops` run first. An economics fault refuses
# economics and nothing else, so a module that will not import is logged and its
# routes are simply not served -- and a fault in the builder, the report or the
# remediation routes, or the portfolio's, leaves the other economics routes served.
try:
    from .economics.api import urlpatterns as economics_urlpatterns
except Exception:
    logger.exception("Economic Exposure's routes could not be loaded; they are not served, and nothing else is")
    economics_urlpatterns = []
try:
    from .economics.scenario_api import urlpatterns as economics_scenario_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's scenario-builder routes could not be loaded; they are not served, and nothing else is"
    )
    economics_scenario_urlpatterns = []
try:
    from .economics.report_api import urlpatterns as economics_report_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's scenario and report routes could not be loaded; they are not served, and nothing else is"
    )
    economics_report_urlpatterns = []
# The override revoke is a STOP (spec, section 35.5): a module of its own that imports
# only the economics models and safety.stops, so a fault in the report, the services
# or the engine leaves it served. Guarded like the rest: a defect in it takes down
# that one route, never the URLconf.
try:
    from .economics.revoke_api import urlpatterns as economics_revoke_urlpatterns
except Exception:
    logger.exception("Economic Exposure's override revoke route could not be loaded; it is not served")
    economics_revoke_urlpatterns = []
try:
    from .economics.remediation_api import urlpatterns as economics_remediation_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's remediation routes could not be loaded; they are not served, and nothing else is"
    )
    economics_remediation_urlpatterns = []
try:
    from .economics.occurrence_api import urlpatterns as economics_occurrence_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's occurrence route could not be loaded; it is not served, and nothing else is"
    )
    economics_occurrence_urlpatterns = []
try:
    from .economics.frequency_evidence_api import (
        urlpatterns as economics_frequency_evidence_urlpatterns,
    )
except Exception:
    logger.exception(
        "Economic Exposure's frequency-evidence route could not be loaded; it is not served, and nothing else is"
    )
    economics_frequency_evidence_urlpatterns = []
try:
    from .economics.outside_evidence_api import (
        urlpatterns as economics_outside_evidence_urlpatterns,
    )
except Exception:
    logger.exception(
        "Economic Exposure's outside-evidence routes could not be loaded; they are not served, and nothing else is"
    )
    economics_outside_evidence_urlpatterns = []
try:
    from .economics.repairs_api import urlpatterns as economics_repairs_urlpatterns
except Exception:
    logger.exception("Economic Exposure's repair routes could not be loaded; they are not served, and nothing else is")
    economics_repairs_urlpatterns = []
try:
    from .economics.paths_api import urlpatterns as economics_paths_urlpatterns
except Exception:
    logger.exception("Economic Exposure's path route could not be loaded; it is not served, and nothing else is")
    economics_paths_urlpatterns = []
try:
    from .economics.measure_next_api import urlpatterns as economics_measure_next_urlpatterns
except Exception:
    logger.exception("Economic Exposure's measure-next route could not be loaded; it is not served, and nothing else is")
    economics_measure_next_urlpatterns = []
try:
    from .economics.ready_reports_api import urlpatterns as economics_ready_reports_urlpatterns
except Exception:
    logger.exception("Economic Exposure's ready-made reports could not be loaded; they are not served, and nothing else is")
    economics_ready_reports_urlpatterns = []
try:
    from .economics.provider_concentration_api import (
        urlpatterns as economics_provider_concentration_urlpatterns,
    )
except Exception:
    logger.exception(
        "Economic Exposure's provider-concentration route could not be loaded; it is not served, and nothing else is"
    )
    economics_provider_concentration_urlpatterns = []
try:
    from .economics.insurance_check_api import urlpatterns as economics_insurance_check_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's insurance-check route could not be loaded; it is not served, and nothing else is"
    )
    economics_insurance_check_urlpatterns = []
try:
    from .economics.health_api import urlpatterns as economics_health_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's data routes (data health, normalization) could not be loaded; they are not "
        "served, and nothing else is"
    )
    economics_health_urlpatterns = []
try:
    from .economics.portfolio_api import urlpatterns as economics_portfolio_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's portfolio routes could not be loaded; they are not served, and nothing else is"
    )
    economics_portfolio_urlpatterns = []
try:
    from .economics.abuse_costs_api import urlpatterns as economics_abuse_costs_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's abuse-costs route could not be loaded; it is not served, and nothing else is"
    )
    economics_abuse_costs_urlpatterns = []
try:
    from .economics.stated_api import urlpatterns as economics_stated_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's tolerance and loss routes could not be loaded; they are not served, and nothing else is"
    )
    economics_stated_urlpatterns = []
try:
    from .economics.forecast_api import urlpatterns as economics_forecast_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's forecast routes could not be loaded; they are not served, and nothing else is"
    )
    economics_forecast_urlpatterns = []
try:
    from .economics.reading.api import urlpatterns as economics_reading_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's reading-desk routes could not be loaded; they are not served, and nothing else is"
    )
    economics_reading_urlpatterns = []
try:
    from .economics.reading.incident_api import urlpatterns as economics_incident_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's routes of the collection of incidents could not be loaded; they are not served, and "
        "nothing else is"
    )
    economics_incident_urlpatterns = []
try:
    from .economics.reading.watch_api import urlpatterns as economics_watch_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's routes of the watches over insurance and duties could not be loaded; they are not served, "
        "and nothing else is"
    )
    economics_watch_urlpatterns = []
try:
    from .economics.reading.ahead_api import urlpatterns as economics_ahead_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's routes of what lies ahead of a deployment could not be loaded; they are not served, and "
        "nothing else is"
    )
    economics_ahead_urlpatterns = []
try:
    from .economics.together_api import (
        urlpatterns as economics_together_urlpatterns,
    )
except Exception:
    logger.exception(
        "Economic Exposure's routes of costs that rise together could not be loaded; they are not served, and nothing else is"
    )
    economics_together_urlpatterns = []
try:
    from .economics.money_tests_api import (
        urlpatterns as economics_money_tests_urlpatterns,
    )
except Exception:
    logger.exception(
        "Economic Exposure's routes of values from a money test could not be loaded; they are not served, and nothing else is"
    )
    economics_money_tests_urlpatterns = []
try:
    from .economics.learning_api import (
        urlpatterns as economics_learning_urlpatterns,
    )
except Exception:
    logger.exception(
        "Economic Exposure's routes of learning from evidence could not be loaded; they are not served, and nothing else is"
    )
    economics_learning_urlpatterns = []
try:
    from .economics.company_api import (
        urlpatterns as economics_company_urlpatterns,
    )
except Exception:
    logger.exception(
        "Economic Exposure's routes of the whole company could not be loaded; they are not served, and nothing else is"
    )
    economics_company_urlpatterns = []
try:
    from .economics.reading.starting_api import (
        urlpatterns as economics_starting_urlpatterns,
    )
except Exception:
    logger.exception(
        "Economic Exposure's routes of outside values and starting values could not be loaded; they are not served, and nothing else is"
    )
    economics_starting_urlpatterns = []
try:
    from .economics.reading.used_api import (
        urlpatterns as economics_outside_used_urlpatterns,
    )
except Exception:
    logger.exception(
        "Economic Exposure's routes of what a scenario took from outside could not be loaded; they are not served, and nothing else is"
    )
    economics_outside_used_urlpatterns = []
try:
    from .economics.reading.concerns_api import (
        urlpatterns as economics_concerns_urlpatterns,
    )
except Exception:
    logger.exception(
        "Economic Exposure's routes of what the news means for a deployment could not be loaded; they are not served, and nothing else is"
    )
    economics_concerns_urlpatterns = []
try:
    from .economics.first_answer_api import urlpatterns as economics_first_answer_urlpatterns
except Exception:
    logger.exception(
        "Economic Exposure's routes of a first answer could not be loaded; they are not served, and nothing else is"
    )
    economics_first_answer_urlpatterns = []
# The legal-obligations routes (the owner's freeze exception 22): a deployment's legal
# obligations read, recorded and superseded. Not a stop, and GUARDED like the economics
# modules, in a guard of its own: a fault there leaves those routes unserved and every
# stop, and every other route, served.
try:
    from .legal_api import urlpatterns as legal_obligation_urlpatterns
except Exception:
    logger.exception("The legal-obligations routes could not be loaded; they are not served, and nothing else is")
    legal_obligation_urlpatterns = []
# The assurance records' routes (assurance.records): lists fixed before they are answered.
# Not a stop, and GUARDED like the rest, in a guard of its own.
try:
    from .records.api import urlpatterns as record_urlpatterns
except Exception:
    logger.exception("The assurance records' routes could not be loaded; they are not served, and nothing else is")
    record_urlpatterns = []
# The advisories' routes (assurance.advisories): the AI stack, read, and the promised fixes.
# Not a stop, and GUARDED like the rest, in a guard of its own.
try:
    from .advisories.api import urlpatterns as advisory_urlpatterns
except Exception:
    logger.exception("The advisories' routes could not be loaded; they are not served, and nothing else is")
    advisory_urlpatterns = []
# The words a bank uses (assurance.words_api), read to an administrator. Not a stop, and GUARDED
# like the rest, in a guard of its own.
try:
    from .words_api import urlpatterns as words_urlpatterns
except Exception:
    logger.exception("The route of a bank's words could not be loaded; it is not served, and nothing else is")
    words_urlpatterns = []
# What a scan may do (assurance.scan_permissions). Not a stop, and GUARDED like the rest, in a guard
# of its own.
try:
    from .scan_permissions.api import urlpatterns as scan_permission_urlpatterns
except Exception:
    logger.exception("The routes of what a scan may do could not be loaded; they are not served, and nothing else is")
    scan_permission_urlpatterns = []
# The register of customers' contracts (assurance.contracts) and the list of weakened guards
# (assurance.weakened). Neither is a stop, and each is GUARDED like the rest, in a guard of its own.
try:
    from .contracts.api import urlpatterns as contract_urlpatterns
except Exception:
    logger.exception("The routes of the register of contracts could not be loaded; they are not served, and nothing else is")
    contract_urlpatterns = []
try:
    from .weakened.api import urlpatterns as weakened_urlpatterns
except Exception:
    logger.exception("The routes of the weakened guards could not be loaded; they are not served, and nothing else is")
    weakened_urlpatterns = []
try:
    from .trace_findings import urlpatterns as trace_finding_urlpatterns
except Exception:
    logger.exception(
        "the route that makes findings of who can read a trace store could not be loaded; it is not served, and nothing else is")
    trace_finding_urlpatterns = []
# The rule map (assurance.rule_map): which records could be evidence for a part of a published
# rule, for administrators, switched off as delivered. Not a stop, and GUARDED like the rest,
# in a guard of its own.
try:
    from .rule_map_api import urlpatterns as rule_map_urlpatterns
except Exception:
    logger.exception("The rule map's routes could not be loaded; they are not served, and nothing else is")
    rule_map_urlpatterns = []

router = DefaultRouter()
router.register(r"deployments", DeploymentViewSet, basename="deployment")
router.register(r"findings", FindingViewSet, basename="finding")
router.register(r"assets", AssetViewSet, basename="asset")
router.register(r"providers", ProviderViewSet, basename="provider")
router.register(r"provider-assertions", ProviderAssertionViewSet, basename="provider-assertion")
router.register(r"unknowns", UnknownViewSet, basename="unknown")
router.register(r"claims", ClaimViewSet, basename="claim")
router.register(r"retest-requirements", RetestRequirementViewSet, basename="retest-requirement")

#: The routes whose stop must commit on its own, whatever wraps a request: a claim's
#: take-down commits the claim and the decision held, and recomputes the decision after
#: that commit (assurance.views._take_down). Were requests wrapped in a transaction where
#: this is deployed (ATOMIC_REQUESTS), the take-down would commit only at the end of the
#: request, and the commit it orders first would not come first. Nothing else the route
#: does needs the request's transaction: its writes are its own atomic() blocks.
#: The pause (``deployment-recompute``) and the dispatch kill switch
#: (``deployment-dispatch-policy``) are stop routes too (safety.stops.STOP_ROUTES):
#: wrapped, each would open the request's transaction, and on SQLite wait for the
#: database's write lock, before its view ran. Each writes in its own atomic() blocks
#: (the pause through ``recompute_decision``, the switch in one save), and what runs
#: after the pause's commit (its owed dispatch) runs after it.
NON_ATOMIC_STOP_ROUTES = frozenset({"claim-transition", "deployment-recompute", "deployment-dispatch-policy"})

_routed = router.urls
for _pattern in _routed:
    if getattr(_pattern, "name", None) in NON_ATOMIC_STOP_ROUTES:
        transaction.non_atomic_requests(_pattern.callback)
        # A stop made through it waits a bounded time for the database (safety.limit).
        _pattern.callback = limited(_pattern.callback)

urlpatterns = (
    _routed
    + economics_urlpatterns
    + economics_scenario_urlpatterns
    + economics_report_urlpatterns
    + economics_revoke_urlpatterns
    + economics_remediation_urlpatterns
    + economics_repairs_urlpatterns
    + economics_paths_urlpatterns
    + economics_measure_next_urlpatterns
    + economics_ready_reports_urlpatterns
    + economics_occurrence_urlpatterns
    + economics_frequency_evidence_urlpatterns
    + economics_outside_evidence_urlpatterns
    + economics_provider_concentration_urlpatterns
    + economics_insurance_check_urlpatterns
    + economics_health_urlpatterns
    + economics_portfolio_urlpatterns
    + economics_abuse_costs_urlpatterns
    + economics_stated_urlpatterns
    + economics_forecast_urlpatterns
    + economics_reading_urlpatterns
    + economics_incident_urlpatterns
    + economics_watch_urlpatterns
    + economics_ahead_urlpatterns
    + economics_together_urlpatterns
    + economics_money_tests_urlpatterns
    + economics_learning_urlpatterns
    + economics_company_urlpatterns
    + economics_starting_urlpatterns
    + economics_outside_used_urlpatterns
    + economics_concerns_urlpatterns
    + economics_first_answer_urlpatterns
    + legal_obligation_urlpatterns
    + record_urlpatterns
    + advisory_urlpatterns
    + words_urlpatterns
    + scan_permission_urlpatterns
    + contract_urlpatterns
    + weakened_urlpatterns
    + trace_finding_urlpatterns
    + rule_map_urlpatterns
)
