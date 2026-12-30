"""No recorded history row is rewritten past its guard: not in bulk, not by an upsert,
not by a fresh instance carrying its key, not by a move.

Every append-only record refuses an update or a delete of a recorded row in its
``save`` and ``delete``; some refuse one in bulk on the queryset too. Two ORM writes
went through none of those, on every append-only record (:mod:`assurance.append_only`):

(a) ``bulk_create(..., update_conflicts=True, update_fields=..., unique_fields=...)`` is
    an upsert, ``INSERT ... ON CONFLICT DO UPDATE``: it rewrote the recorded row holding
    the key, in place. Every record's default queryset now refuses it, with the
    record's own refusal, before any SQL, by keyword, by position, on a filtered
    queryset and through ``abulk_create``. A plain ``bulk_create`` of new rows still
    inserts them, and ``ignore_conflicts=True`` (which drops a row whose key is taken
    and leaves the recorded one exactly as it was) is not refused. The economics
    records already refused every ``bulk_create``, and still do.

(b) A reverse foreign key's ``add(row)`` (bulk, the default) moved a recorded row to
    another parent with an ``UPDATE`` through the base manager; ``set`` adds the same
    way, and on a nullable key ``remove`` and ``clear`` nulled it. Each history key's
    reverse accessor is now gone (``related_name="+"``) where nothing read it, and
    refuses all four where something does (a ``HistoryForeignKey``), while reads
    (``all``, ``filter``, ``count``, a prefetch) and ``create`` work as before.

(c) The base manager stays Django's plain one on EVERY append-only record, the edge
    history's included: the deployment's cascade and removing an operator (a stop,
    ``accounts:user-detail`` DELETE, which nulls every account column naming them) run
    through it. Removing an operator named on a row of every kind is still 204 through
    the real route, nulls exactly those columns and changes nothing else.

(d) A fresh instance carrying a recorded row's key (``Model(pk=<recorded>,
    ...).save()``) passed every non-economics record's ``save``, which checked only
    ``_state.adding``, and Django's save then tried an UPDATE: it overwrote the row.
    Every ``save`` now writes an INSERT and nothing else, as the economics records'
    always did, so it fails on the key (``IntegrityError``), and a save asking for an
    update (``force_update``, ``update_fields``) is refused before any SQL.

(e) A queryset ``update()``, ``bulk_update()`` or ``delete()`` rewrote or removed the
    rows of the seven records whose ``save`` alone refused (``ToolContract``,
    ``AuthorityChain``, ``IdentityEvidence``, ``EffectReconciliationReceipt``, the two
    Achilles records, ``RoleGrant``). Every record's queryset now refuses all three, as
    the approval and edge histories' did; ``RoleGrant`` refuses a row's ``delete`` too.
    No writer used any of them but four test fixtures, which now write through the
    base manager; promoting, demoting and removing an operator (two of them stops)
    still answer through the real routes.

A gate-attested hop citing a version still resolves to what the gate signed after
every one of these is attempted on the rows it reads.

On master the upsert and the moves go through, so those tests fail there; the
economics upsert, the stop and the cascade already held there and are pinned.
(:mod:`assurance.append_only` is imported where a test reads it, so that the rest of
this file runs on master and shows each write going through.)
"""

from __future__ import annotations

import inspect
import uuid
from datetime import UTC, date, datetime, timedelta

import pytest
from asgiref.sync import async_to_sync
from django.apps import apps
from django.contrib.auth import get_user_model
from django.db import IntegrityError, connection, models, transaction
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from accounts.models import RoleGrant
from audit.models import (
    GatewayRecord,
    GatewayRewriteRefused,
    GatewayRouteChoice,
    GatewaySignature,
    GatewayWatched,
)
from assurance import gate_approval, incident_scope, observed_effects, recovery_record
from assurance.economics import models as econ
from assurance.economics.first_models import (
    GuidedAnswer,
    GuidedConfirmation,
    GuidedRound,
    MoneyPlaceDecision,
    RangePractice,
)
from assurance.economics.reading.incident_models import Incident, IncidentAct, IncidentLoss, IncidentMark, IncidentReport
from assurance.economics.reading.watch_models import AboutDeployment, WatchDraft, WatchEntry, OtherNames
from assurance.economics.reading.starting_models import OutsideValue, PriceStated, StartingRelease, StartingReleaseAct
from assurance.economics.reading.models import (
    OutsideLicenceReview,
    OutsideContents,
    OutsideRecord,
    OutsideRound,
    OutsideRoundEnd,
    OutsideRoundLine,
    OutsideSighting,
    OutsideSourceSwitch,
    ReadingRewriteRefused,
)
from assurance.handovers.models import Allowed as HandoverAllowed
from assurance.handovers.models import HandoverRewriteRefused, KeptResult, LessonNote
from assurance.handovers.models import Piece as HandoverPiece
from assurance.handovers.models import Refusal as HandoverRefusal
from assurance.handovers.models import Row as HandoverRow
from assurance.models import (
    AchillesScanRefusal,
    AchillesScanResult,
    AchillesScanRewriteRefused,
    ApprovalVersion,
    ApprovalVersionRewriteRefused,
    Asset,
    AssuranceClaim,
    AuthorityChain,
    AuthorityChainRewriteRefused,
    AuthorityEdgeVersion,
    AuthorityEdgeVersionRewriteRefused,
    ClaimFooting,
    Deployment,
    EffectReconciliationReceipt,
    EffectReconciliationRewriteRefused,
    Evidence,
    Finding,
    FindingStatusChange,
    FindingStatusChangeRewriteRefused,
    IdentityEvidence,
    IdentityEvidenceRewriteRefused,
    IncidentScopeRevision,
    IncidentScopeRewriteRefused,
    RecoveryReceipt,
    RecoveryReceiptRewriteRefused,
    RecoveryRecord,
    RecoveryRecordRewriteRefused,
    RepairContract,
    RepairVerification,
    RetestCheck,
    RetestClosureEvidence,
    ToolContract,
    ToolContractRewriteRefused,
)
from assurance.advisories import packing
from assurance.watching.models import HeardSpan, OwnSpan, SpanRewriteRefused, WatchersExpected
from assurance.advisories.models import (
    AdvisoryCopy,
    AdvisoryReading,
    AdvisoryRecordRewriteRefused,
    FixPromise,
    OwnedList,
    PromiseLook,
    SecretsFound,
)
from assurance.claim_footing import FootingIsAppendOnly
from assurance.customer_data.models import CustomerRemovalOrder, CustomerRemovalRewriteRefused, CustomerRemovalStep
from assurance.repair_contract import ContractIsAppendOnly
from assurance.records import collected, copies, fixed_lists, run_inputs, runs
from assurance.records.models import (
    AssuranceRecordRewriteRefused,
    CollectedRecord,
    CopyTable,
    DeviceReport,
    DeviceSheet,
    FailureCard,
    FindingBeginning,
    FixedList,
    LineExamination,
    ListAnswer,
    MeasuredRun,
    OutsideReport,
    PairedRun,
    PartVersion,
    PeopleCount,
    RecoveryAct,
    RecoveryEntry,
    RepairPlan,
    RepairPlanAct,
    RepairTry,
    ResultFooting,
    RetestOwner,
    SupplierSheet,
)
from assurance.records.models import (
    AssessmentAgreement, AttributionEntry, AttributionYes, ConnectionList, ConnectionLook, CrossoverRun, DependentsEntry, DestinationsEntry, HandoffPackage, IncidentRecordEntry, MoneyWay, OutageCounts,
    OwnIncidentEntry, RepairObjects, TraceStoreAccess, WorkflowPackage, WorkflowPackageDecision,
)
from assurance.repair_states import VerificationIsAppendOnly
from assurance.scan_permissions.models import (
    ScanPermissionDefault, ScanPermissionRewriteRefused, ScanPermissionSet, ScanPermissionSetting, ScanPermissionUse,
)
from assurance.contracts.models import ContractRecord, ContractRewriteRefused
from assurance.weakened.models import WeakenedGuardSeen, WeakenedGuardTold, WeakenedRewriteRefused
from claimsfile.models import ClaimsFileRewriteRefused, ClaimsFileVersion
from safety import stops
from safety.models import GatewayModeChange, GatewayModeRewriteRefused
from tests import assurance_record_rows as record_rows
from tests import repair_contracts
from tests.test_an_observed_effect_proves_the_produces_hop import TOKEN
from tests.test_economics_records import _fx, _index, _scenario, _source
from tests.test_spine_authority_chain import WF, _world
from tests.test_the_gate_attests_the_approval_it_read import _chain, _reading, _record

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("engine_keyring")]

User = get_user_model()
NOW = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)

#: Every append-only record and the refusal it rewrites are refused with. The answer
#: key: a test below finds every model that is append-only by its guard or its
#: docstring, and holds that set to this one plus the three below.
#: The gateway's own record: of no deployment, so no deployment's delete takes it.
GATEWAY_ROWS = (GatewayRecord, GatewayRouteChoice, GatewaySignature, GatewayWatched)

APPEND_ONLY = {
    RoleGrant: ValueError,
    GatewayModeChange: GatewayModeRewriteRefused,
    **{model: GatewayRewriteRefused for model in GATEWAY_ROWS},
    RepairContract: ContractIsAppendOnly,
    RepairVerification: VerificationIsAppendOnly,
    ClaimFooting: FootingIsAppendOnly,
    ToolContract: ToolContractRewriteRefused,
    AuthorityChain: AuthorityChainRewriteRefused,
    ApprovalVersion: ApprovalVersionRewriteRefused,
    AuthorityEdgeVersion: AuthorityEdgeVersionRewriteRefused,
    IdentityEvidence: IdentityEvidenceRewriteRefused,
    EffectReconciliationReceipt: EffectReconciliationRewriteRefused,
    AchillesScanResult: AchillesScanRewriteRefused,
    AchillesScanRefusal: AchillesScanRewriteRefused,
    RecoveryRecord: RecoveryRecordRewriteRefused,
    IncidentScopeRevision: IncidentScopeRewriteRefused,
    RecoveryReceipt: RecoveryReceiptRewriteRefused,
    ClaimsFileVersion: ClaimsFileRewriteRefused,
    FixedList: AssuranceRecordRewriteRefused,
    ListAnswer: AssuranceRecordRewriteRefused,
    MeasuredRun: AssuranceRecordRewriteRefused,
    OutsideReport: AssuranceRecordRewriteRefused,
    RepairPlan: AssuranceRecordRewriteRefused,
    RepairPlanAct: AssuranceRecordRewriteRefused,
    RepairTry: AssuranceRecordRewriteRefused,
    HandoverRow: HandoverRewriteRefused,
    HandoverRefusal: HandoverRewriteRefused,
    KeptResult: HandoverRewriteRefused,
    HandoverPiece: HandoverRewriteRefused,
    HandoverAllowed: HandoverRewriteRefused,
    LessonNote: HandoverRewriteRefused,
    RecoveryEntry: AssuranceRecordRewriteRefused,
    RecoveryAct: AssuranceRecordRewriteRefused,
    PartVersion: AssuranceRecordRewriteRefused,
    ResultFooting: AssuranceRecordRewriteRefused,
    RetestOwner: AssuranceRecordRewriteRefused,
    OwnIncidentEntry: AssuranceRecordRewriteRefused,
    AttributionEntry: AssuranceRecordRewriteRefused,
    AttributionYes: AssuranceRecordRewriteRefused,
    HandoffPackage: AssuranceRecordRewriteRefused,
    ConnectionList: AssuranceRecordRewriteRefused,
    ConnectionLook: AssuranceRecordRewriteRefused,
    IncidentRecordEntry: AssuranceRecordRewriteRefused,
    DependentsEntry: AssuranceRecordRewriteRefused,
    RepairObjects: AssuranceRecordRewriteRefused,
    OutageCounts: AssuranceRecordRewriteRefused,
    TraceStoreAccess: AssuranceRecordRewriteRefused,
    MoneyWay: AssuranceRecordRewriteRefused,
    WorkflowPackage: AssuranceRecordRewriteRefused,
    WorkflowPackageDecision: AssuranceRecordRewriteRefused,
    AssessmentAgreement: AssuranceRecordRewriteRefused,
    CrossoverRun: AssuranceRecordRewriteRefused,
    ScanPermissionDefault: ScanPermissionRewriteRefused,
    ScanPermissionSetting: ScanPermissionRewriteRefused,
    ScanPermissionUse: ScanPermissionRewriteRefused,
    ScanPermissionSet: ScanPermissionRewriteRefused,
    ContractRecord: ContractRewriteRefused,
    WeakenedGuardTold: WeakenedRewriteRefused,
    WeakenedGuardSeen: WeakenedRewriteRefused,
    DestinationsEntry: AssuranceRecordRewriteRefused,
    WatchersExpected: AssuranceRecordRewriteRefused,
    HeardSpan: SpanRewriteRefused,
    OwnSpan: SpanRewriteRefused,
    LineExamination: AssuranceRecordRewriteRefused,
    OwnedList: AdvisoryRecordRewriteRefused,
    AdvisoryCopy: AdvisoryRecordRewriteRefused,
    AdvisoryReading: AdvisoryRecordRewriteRefused,
    SecretsFound: AdvisoryRecordRewriteRefused,
    FindingBeginning: AssuranceRecordRewriteRefused,
    PairedRun: AssuranceRecordRewriteRefused,
    FindingStatusChange: FindingStatusChangeRewriteRefused,
    CollectedRecord: AssuranceRecordRewriteRefused,
    SupplierSheet: AssuranceRecordRewriteRefused,
    PeopleCount: AssuranceRecordRewriteRefused,
    DeviceSheet: AssuranceRecordRewriteRefused,
    DeviceReport: AssuranceRecordRewriteRefused,
    CustomerRemovalOrder: CustomerRemovalRewriteRefused,
    CustomerRemovalStep: CustomerRemovalRewriteRefused,
    CopyTable: AssuranceRecordRewriteRefused,
    FixPromise: AdvisoryRecordRewriteRefused,
    PromiseLook: AdvisoryRecordRewriteRefused,
    FailureCard: AssuranceRecordRewriteRefused,
    **{
        model: ReadingRewriteRefused
        for model in (
            OutsideLicenceReview, OutsideSourceSwitch, OutsideRound, OutsideRoundEnd, OutsideRoundLine,
            OutsideRecord, OutsideSighting, OutsideContents, Incident, IncidentAct, IncidentLoss, IncidentMark, IncidentReport,
            WatchDraft, WatchEntry,
            OutsideValue, StartingRelease, StartingReleaseAct,
        )
    },
    **{
        model: econ.EconomicsRewriteRefused
        for model in (
            econ.FinancialSource, econ.FinancialSourceTrustRaise, econ.ModelInventoryEntry, econ.FinancialScenario,
            econ.ScenarioReview, econ.SensitiveOverride, econ.OverrideApproval, econ.OverrideRevocation,
            econ.FXObservation, econ.CostIndexObservation, econ.FinancialSourceFetch, econ.FinancialSourceRecords,
            econ.CustomerParameterSet, econ.FinancialParameter, econ.LossEvent, econ.LossComponent,
            econ.ScenarioBuild, econ.CausalEffect, econ.EffectFinding, econ.FigureNormalization,
            econ.FinancialNormalizationPolicy, econ.SimulationResult, econ.FinancialValidityCard,
            econ.FinancialExposureReceipt, econ.SimulationCharts, econ.RemediationOption,
            econ.ExposureDependencies, econ.ExposureStaleness, econ.ExposureRefresh, econ.CorrelationGroup,
            econ.PortfolioResult,
            econ.ToleranceLine, econ.LossEntry, econ.StatedConfirmation, econ.TailReading, econ.ScenarioOccurrence,
            econ.FrequencyEvidence,
            PriceStated,
            econ.LossForecast, econ.PeriodStatement, econ.PeriodConfirmation, econ.PolicyWording, econ.RepairList,
            econ.CostsTogether, econ.ValueFromTest, econ.LearningDecision, econ.MeasuredTime, econ.CompanyTotal,
            econ.CompanyConfirmation,
            AboutDeployment, OtherNames,
            MoneyPlaceDecision, GuidedRound, GuidedAnswer, GuidedConfirmation, RangePractice,
        )
    },
}

#: Documented as append-only (or as history) with no guard to get past: rows a writer
#: rewrites by design (a claim's status and windows), or ones nothing refuses at all.
#: Not this change's to guard; listed so a new one is not missed.
DOCUMENTED_NOT_GUARDED = {
    AssuranceClaim: "a claim version's status and windows are rewritten by design (supersede, lifecycle)",
    RetestClosureEvidence: "documented append-only; nothing refuses a rewrite of it at all",
    RetestCheck: "documented append-only; nothing refuses a rewrite of it at all",
}

#: Every history key whose reverse accessor something reads: it reads, and never moves.
GUARDED = {
    (ApprovalVersion, "deployment"): "approval_versions",
    (ApprovalVersion, "declared_by"): "declared_approval_versions",
    (RepairContract, "finding"): "repair_contracts",
    (RepairVerification, "finding"): "repair_verifications",
    (FindingStatusChange, "finding"): "status_changes",
    (AchillesScanResult, "deployment"): "achilles_scan_results",
    (AchillesScanRefusal, "deployment"): "achilles_scan_refusals",
    (econ.FinancialScenario, "supersedes"): "superseded_by",
    (econ.ScenarioReview, "scenario"): "reviews",
    (econ.OverrideApproval, "override"): "approvals",
    (econ.OverrideRevocation, "override"): "revocations",
    (econ.FXObservation, "source"): "fx_observations",
    (econ.CostIndexObservation, "source"): "cost_index_observations",
}

#: Every reverse accessor this change removed, by the key it belonged to: nothing read
#: it, and it moved a recorded row.
REMOVED = {
    (ToolContract, "deployment"): "tool_contracts",
    (ToolContract, "asset"): "tool_contracts",
    (AuthorityChain, "deployment"): "authority_chains",
    (AuthorityChain, "recorded_by"): "authority_chains",
    (AuthorityEdgeVersion, "deployment"): "authority_edge_versions",
    (IdentityEvidence, "deployment"): "identity_evidence",
    (EffectReconciliationReceipt, "deployment"): "effect_reconciliations",
    (econ.FinancialSource, "deployment"): "financial_sources",
    (econ.FinancialSource, "recorded_by"): "economics_sources_recorded",
    (econ.FinancialSourceTrustRaise, "from_version"): "trust_raises",
    (econ.FinancialSourceTrustRaise, "requested_by"): "economics_trust_raises_requested",
    (econ.FinancialSourceTrustRaise, "approved_by"): "economics_trust_raises_approved",
    (econ.FinancialSourceTrustRaise, "withdrawn_by"): "economics_trust_raises_withdrawn",
    (econ.ModelInventoryEntry, "recorded_by"): "economics_inventory_recorded",
    (econ.FinancialScenario, "deployment"): "financial_scenarios",
    (econ.FinancialScenario, "author"): "economics_scenarios_authored",
    (econ.ScenarioReview, "reviewer"): "economics_reviews",
    (econ.SensitiveOverride, "scenario"): "sensitive_overrides",
    (econ.SensitiveOverride, "requested_by"): "economics_overrides_requested",
    (econ.OverrideApproval, "approver"): "economics_override_approvals",
    (econ.OverrideRevocation, "revoked_by"): "economics_override_revocations",
    (econ.CustomerParameterSet, "author"): "economics_parameter_sets_authored",
    (econ.RemediationOption, "author"): "economics_remediation_options_authored",
    (econ.ExposureRefresh, "author"): "economics_refreshes_authored",
    (econ.CorrelationGroup, "author"): "economics_correlation_groups_authored",
}


# ------------------------------------------------------------------ the world


class World:
    """Two deployments, the people, a finding and an asset, and one recorded row of
    every append-only record whose row a test can write through its own writer."""

    def __init__(self):
        self.dep = Deployment.objects.create(name="history-kept")
        self.other = Deployment.objects.create(name="history-elsewhere")
        self.leaver = User.objects.create_user(username="leaver", password="x", role="admin")
        self.alice = User.objects.create_user(username="alice", password="x", role="admin")
        self.bob = User.objects.create_user(username="bob", password="x", role="admin")
        # Promoted by nobody: the economics rules read the leaver's, alice's and bob's
        # grants, so the grant recorded here is someone else's.
        self.grantee = User.objects.create_user(username="grantee", password="x", role="analyst")
        self.finding = self._finding("fp-kept")
        self.asset = Asset.objects.create(deployment=self.dep, kind=Asset.Kind.MCP_SERVER, name="crm", identifier="crm-mcp")
        # A recovery step is the first of its own incident's, so each built one is
        # derived and its build reads nothing (the imposter is built inside a capture).
        self.incidents = {n: self._finding(f"fp-incident-{n}") for n in range(1, 10)}
        # A scope revision is the first of its own incident's too (incidents of their
        # own, so that no recovery step above is derived under one), and names this
        # asset and this evidence, resolved here once so that its build reads nothing.
        self.scoped = {n: self._finding(f"fp-scoped-{n}") for n in range(1, 10)}
        self.scope = self._scope(self.finding, self.asset)
        # The gateway's record for the signatures built, so that their build reads nothing.
        self.gateway_record = _gateway_record(self, 900)
        self.gateway_record.save()
        # A list for the answers built, so that their build reads nothing.
        self.fixed_list = _fixed_list(self, 900)
        self.fixed_list.save()
        # A list for the readings built, so that their build reads nothing.
        self.owned_list = _owned_list(self, 900)
        self.owned_list.save()
        # And a promise for the looks built.
        self.promise = _fix_promise(self, 900)
        self.promise.save()
        # A plan for the acts built.
        self.repair_plan = _repair_plan(self, 900)
        self.repair_plan.save()
        # A report for the examinations built, for the same reason.
        self.outside_report = _outside_report(self, 900)
        self.outside_report.save()
        # A claim version for each footing built, so that its build reads nothing.
        self.claims = {n: _claim(self.dep, n) for n in range(1, 10)}
        # The reading desk's parents, for the same reason: rounds of their own numbers,
        # one review and one record.
        self.reading_rounds = {n: _outside_round(self, 100 + n) for n in range(1, 10)}
        self.licence_review = _licence_review(self, 100)
        for row in (*self.reading_rounds.values(), self.licence_review):
            row.save()
        self.reading_record = _outside_record(self, 100)
        self.reading_record.save()
        # Records of their own for the rows that stand one to a record, made here so that building such a row
        # writes nothing.
        self.spare_records = {n: _outside_record(self, 200 + n) for n in (1, 2, 3, 4, 6, 7, 8, 9)}
        for spare in self.spare_records.values():
            spare.save()
        # One incident of somebody else with one report, for the rows that stand under them.
        self.other_incident = Incident(recorded_by_ref="user:1")
        self.other_incident.save()
        self.incident_report = IncidentReport(incident=self.other_incident, said={"n": 0}, recorded_by_ref="user:1")
        self.incident_report.save()
        self.rows = {}
        for model, (build, _field, _value) in RECORDS.items():
            self.rows[model] = build(self, 1)
            self.rows[model].save()
        self.rows.update(self._economics())

    def _finding(self, fingerprint, deployment=None):
        return Finding.objects.create(
            deployment=deployment or self.dep, fingerprint=fingerprint, finding_type="sql_injection",
            title="SQLi", severity="critical",
        )

    @staticmethod
    def _scope(finding, asset):
        """What a scope revision of ``finding``'s deployment holds: this asset, resting
        on one piece of that finding's evidence, each as the record stores it."""
        evidence = Evidence.objects.create(finding=finding, classification="technically_verified")
        return {
            "items": incident_scope.resolve_items(finding, [{"kind": "asset", "ref": str(asset.uuid)}]),
            "evidence": incident_scope.resolve_evidence(finding, [str(evidence.uuid)]),
        }

    def _economics(self):
        source = _source(recorded_by=self.leaver)
        scenario = _scenario(self.dep, self.leaver, title="theirs to write")
        theirs = _scenario(self.dep, self.alice, title="someone else's")
        asked = econ.SensitiveOverride.objects.create(
            scenario=scenario, subject="revenue_per_hour", reason="customer-confirmed", requested_by=self.leaver
        )
        approved = econ.SensitiveOverride.objects.create(
            scenario=theirs, subject="x", reason="y", requested_by=self.bob
        )
        return {
            econ.FinancialSource: source,
            econ.FXObservation: _fx(source),
            econ.CostIndexObservation: _index(source),
            econ.ModelInventoryEntry: econ.ModelInventoryEntry.objects.create(
                model_id="m", version="1", owner="o", intended_use="u", limitations="l", recorded_by=self.leaver
            ),
            econ.FinancialScenario: _scenario(self.dep, self.leaver, title="revised", supersedes=scenario),
            econ.ScenarioReview: econ.ScenarioReview.objects.create(
                scenario=theirs, reviewer=self.leaver, verdict="approved"
            ),
            econ.SensitiveOverride: asked,
            econ.OverrideApproval: econ.OverrideApproval.objects.create(override=approved, approver=self.leaver),
            econ.OverrideRevocation: asked.revoke(by=self.leaver, reason="approved in error"),
        }

    def another(self, model):
        """A new parent of ``model``'s kind, to move a row to."""
        n = User.objects.count() + Deployment.objects.count()
        if model is Deployment:
            return Deployment.objects.create(name=f"elsewhere-{n}")
        if model is User:
            return User.objects.create_user(username=f"someone-{n}", password="x")
        if model is Finding:
            return self._finding(f"fp-{n}")
        if model is Asset:
            return Asset.objects.create(deployment=self.dep, kind=Asset.Kind.MCP_SERVER, name=f"a{n}", identifier=f"a{n}")
        if model is FixedList:
            row = _fixed_list(self, 1000 + n)
            row.save()
            return row
        if model is OwnedList:
            row = _owned_list(self, 1000 + n)
            row.save()
            return row
        if model is FixPromise:
            row = _fix_promise(self, 1000 + n)
            row.save()
            return row
        if model is RepairPlan:
            row = _repair_plan(self, 1000 + n)
            row.save()
            return row
        if model is OutsideReport:
            row = _outside_report(self, 1000 + n)
            row.save()
            return row
        if model is econ.FinancialSource:
            return _source(source_key=f"source-{n}")
        if model is econ.FinancialScenario:
            return _scenario(self.dep, self.alice, title=f"another {n}")
        if model is econ.SensitiveOverride:
            return econ.SensitiveOverride.objects.create(
                scenario=_scenario(self.dep, self.alice, title=f"another {n}"), subject="x", reason="y",
                requested_by=self.alice,
            )
        raise AssertionError(model)


def _role_grant(w, n):
    return RoleGrant(
        account_pk=w.grantee.pk, account_username="grantee", role="analyst", granted_at=NOW - timedelta(days=30 - n)
    )


def _gateway_record(w, n):
    return GatewayRecord(document={"n": n}, digest="sha256:" + f"{n:03x}0" * 16, drafted_by_ref=f"user:{n}")


def _repair_contract(w, n):
    return RepairContract(
        finding=w.finding, version=n, prohibited_effect=repair_contracts.EFFECT,
        preserved_behaviours=list(repair_contracts.BEHAVIOURS), agreed_by=w.leaver,
    )


def _repair_verification(w, n):
    return RepairVerification(finding=w.finding, property=f"integrity-{n}", kind="root_fix", recorded_by=w.leaver)


def _claim(deployment, n):
    return AssuranceClaim.objects.create(
        deployment=deployment, claim_type="ai_bom", statement="the BOM names every component",
        fingerprint=f"{n:064x}", system_fingerprint="ab" * 32, policy_version="p1", environment="production",
    )


def _claim_footing(w, n, claim=None):
    claim = claim or w.claims[n]
    return ClaimFooting(claim=claim, deployment=claim.deployment, ran_on={str(w.asset.uuid): "cd" * 32}, rests_on=[])


def _tool_contract(w, n):
    return ToolContract(
        deployment=w.dep, asset=w.asset, tool_kind="mcp_server", tool_identifier="crm-mcp", digest=f"{n:02x}" * 32,
        contract={"identifier": "crm-mcp", "n": n},
    )


def _authority_chain(w, n):
    return AuthorityChain(
        deployment=w.dep, workflow="refund", effect=f"refund-{n}", hops=[{"from": "a", "relation": "r", "to": "b"}],
        digest="sha256:" + f"{n:02x}" * 32, recorded_by=w.leaver,
    )


def _approval_version(w, n):
    return ApprovalVersion(
        deployment=w.dep, workflow="refund", digest=f"{n:02x}" * 32, tools=[["mcp_server", "crm-mcp", "c0" * 32]],
        in_force_from=NOW + timedelta(n), declared_by=w.leaver,
    )


def _edge_version(w, n):
    return AuthorityEdgeVersion(
        deployment=w.dep, kind="invokes", source=str(w.asset.uuid), target=f"tool-{n}", in_force=True,
        noticed_at=NOW + timedelta(n),
    )


def _identity_evidence(w, n):
    return IdentityEvidence(
        deployment=w.dep, kind="authentication", outcome_id=f"identity-{n}", observer_engine="athena",
        observer_key_id="k1", evidence_digest="sha256:" + "e1" * 32, envelope={"payloadType": "x"},
        document={"n": n}, replay_key=f"replay-{n}", principal="svc-x", witness="mythos", observed_at=NOW,
    )


def _reconciliation(w, n):
    return EffectReconciliationReceipt(
        deployment=w.dep, receipt_id=f"receipt-{n}", dispatch_id="dispatch-1", attempt=n, gate_outcome_id="gate-1",
        workflow="refund", answer="applied", conclusion="produced", provider="crm", read_at=NOW,
        observer_key_id="k1", envelope_digest="sha256:" + "f1" * 32, envelope={"payloadType": "x"},
    )


def _scan_result(w, n):
    return AchillesScanResult(
        deployment=w.dep, outcome_id=f"scan-outcome-{n}", scan_id=f"scan-{n}", release="r1",
        observer_engine="achilles", observer_key_id="k1", evidence_digest="sha256:" + "a2" * 32,
        scan_status="completed", observed_at=NOW, envelope={"payloadType": "x"}, document={"scan": n},
    )


def _scan_refusal(w, n):
    return AchillesScanRefusal(deployment=w.dep, code="tampered", reason=f"the signed digest does not match ({n})")


def _recovery_record(w, n, finding=None):
    finding = finding or w.incidents[n]
    links = {
        "incident": str(finding.uuid), "evidence": [], "permits": [], "receipts": [], "decision": None,
        "repair_contract": None, "closure_evidence": None, "unknowns": [], "gaps": [], "restrictions": [],
        "uncertainty": [],
    }
    return recovery_record.draft(finding, version=1, links=links, recorded_by=w.leaver, recorded_at=NOW)


def _scope_revision(w, n, finding=None, scope=None):
    return IncidentScopeRevision(
        finding=finding or w.scoped[n], revision=1, reason=f"what the scan reached ({n})", declared_by=w.leaver,
        declared_at=NOW, **(scope or w.scope),
    )


def _fixed_list(w, n):
    return FixedList(
        deployment=w.dep, purpose=fixed_lists.CHECKLIST, key=f"list-{n}", version=1, template_version="v1",
        items=[{"id": "logs", "text": "The logs are kept."}], content_digest="sha256:" + f"{n:064x}", fixed_by_ref="user:1",
    )


def _list_answer(w, n):
    return ListAnswer(
        list=w.fixed_list, item_id="logs", answer="yes", answered_by_ref=f"user:{n}",
        evidence=[{"kind": "evidence", "ref": "00000000-0000-4000-8000-000000000000"}],
    )


def _measured_run(w, n, dep=None):
    dep = dep or w.dep
    inputs = {
        "schema": run_inputs.SCHEMA, "deployment": str(dep.uuid), "run": f"run-{n}", "family": "refunds",
        "setting": "deployment", "ended": "completed", "criteria": "", "header": {},
        "counts": {"unauthorized_campaigns": {
            "numerator": 0, "denominator": 10, "unknown": 0,
            "evidence": [{"kind": "artifact", "ref": "sha256:" + "ab" * 32}]}},
    }
    document = run_inputs.document_of(inputs)
    return MeasuredRun(
        deployment=dep, family="refunds", inputs=inputs, inputs_digest=runs.digest(inputs), document=document,
        document_digest=runs.digest(document), basis="reported", recorded_by_ref=f"user:{n}",
    )


def _people_count(w, n, dep=None):
    return PeopleCount(
        deployment=dep or w.dep, finding_ref=f"00000000-0000-4000-8000-{n:012d}", version=1, document={"n": n},
        content_digest="sha256:" + "ab" * 32, recorded_by_ref=f"user:{n}",
    )


def _owned_list(w, n):
    components = [{"product_id": "pkg:pypi/sample", "id_basis": "exact", "name": "sample", "version": str(n),
                   "version_basis": "installed"}]
    return OwnedList(
        deployment=w.dep, place=f"host {n}", source="package_list", format="pip", total=1,
        packed=packing.pack(components), digest=packing.digest_of(components), recorded_by_ref="user:1",
    )


def _advisory_copy(w, n):
    return AdvisoryCopy(
        source="osv", ecosystem="PyPI", state="whole", sha256=f"{n:064x}", size=n, records=n, newest_change=NOW,
        fetched_at=NOW, brought_by="person", recorded_by_ref="user:1",
    )


def _advisory_reading(w, n):
    content = {"named": [], "rest": [], "advisories": {}, "schema": f"sample/{n}"}
    return AdvisoryReading(
        owned_list=w.owned_list, as_of=NOW, rule="sha256:" + f"{n:064x}", copies=[], counts={},
        packed=packing.pack(content), digest=packing.digest_of(content),
    )


def _secrets_found(w, n):
    return SecretsFound(
        deployment=w.dep, place=f"export {n}", file_sha256=f"{n:064x}", whole=True, records=n, secrets=0,
        packed=packing.pack({}), digest=packing.digest_of({}), recorded_by_ref="user:1",
    )


def _finding_beginning(w, n):
    return FindingBeginning(
        deployment=w.dep, finding_ref=f"00000000-0000-4000-8000-{n:012d}", found_first_by="customer", evidence=[],
        stated_by_ref=f"user:{n}")


def _paired_run(w, n):
    inputs = record_rows.pairs(w.dep, f"run-{n}", [record_rows.case("one", "ordinary", (1, 1), (1, 0))])
    return PairedRun(
        deployment=w.dep, case_set="ordinary-requests", inputs=inputs, inputs_digest=runs.digest(inputs),
        basis="reported", recorded_by_ref=f"user:{n}")


def _status_change(w, n):
    return FindingStatusChange(
        finding=w.finding, from_status="open", to_status="false_positive", changed_by_ref=f"user:{n}")


def _device_sheet(w, n):
    return DeviceSheet(
        deployment=w.dep, key=f"device-{n}", version=1, said={"n": n}, content_digest="sha256:" + f"{n:064x}",
        recorded_by_ref="user:1",
    )


def _device_report(w, n):
    return DeviceReport(
        deployment=w.dep, device="device-1", kind="reading", at=NOW, said={"n": n},
        content_digest="sha256:" + f"{n:064x}", recorded_by_ref="user:1",
    )


def _supplier_sheet(w, n):
    return SupplierSheet(
        deployment=w.dep, key="printer", supplier="Example Print", version=n, copies=[],
        supersedes=None if n == 1 else "sha256:" + f"{n - 1:064x}",
        content_digest="sha256:" + f"{n:064x}", recorded_by_ref=f"user:{n}")


def _collected_record(w, n, dep=None):
    dep = dep or w.dep
    seen_at = datetime(2026, 1, 5, 9, n % 60, tzinfo=UTC)
    document = {
        "schema": copies.SCHEMA, "deployment": str(dep.uuid), "software": "payments-api", "copy": f"copy-{n}",
        "event": "running", "artifact": "sha256:" + "ab" * 32, "seen_at": seen_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    }
    return CollectedRecord(
        deployment=dep, kind="running_copy", subject=f"copy-{n}", belongs_to="payments-api", event="running",
        document=document, document_digest=collected.digest(document), basis="observed", envelope={"signed": True},
        signer=collected.SIGNERS[0], key_id="kid", observed_at=seen_at, recorded_by_ref=f"user:{n}",
    )


def _removal_order(w, n):
    return CustomerRemovalOrder(named={"engagements": [n], "systems": []}, reason="other", asked_by_ref=f"user:{n}")


def _removal_step(w, n):
    # One order for them all, written as the world is made: a build writes nothing of its own.
    if not hasattr(w, "ordered"):
        w.ordered = _removal_order(w, n)
        w.ordered.save()
    return CustomerRemovalStep(order=w.ordered, kind="stopped", recorded_by_ref=f"user:{n}")


def _copy_table(w, n):
    return CopyTable(
        deployment=w.dep, build=f"build {n}", collected_on=date(2026, 1, 5), table={"n": n},
        content_digest="sha256:" + f"{n:064x}", recorded_by_ref="user:1",
    )


def _fix_promise(w, n):
    return FixPromise(
        deployment=w.dep, product_id="pkg:pypi/sample", said_by=f"maintainer {n}", said_where="their tracker",
        said_on=NOW.date(), words="next month", look_again_on=NOW.date(), recorded_by_ref="user:1",
    )


def _promise_look(w, n):
    return PromiseLook(
        promise=w.promise, looked_on=NOW.date(), found="not_out", saw=f"nothing yet ({n})", where="their tracker",
        look_again_on=NOW.date() + timedelta(days=1), recorded_by_ref="user:1",
    )


def _failure_card(w, n):
    return FailureCard(
        deployment=w.dep, subject_kind="finding", subject_ref=f"00000000-0000-4000-8000-{n:012x}", revision=1,
        engineering_owner_ref="user:1", engineering_owner_name="one", customer_owner_ref="user:2", customer_owner_name="two",
        recorded_by_ref=f"user:{n}",
    )


def _licence_review(w, n):
    return OutsideLicenceReview(
        source_key=f"source-{n}", address="https://example.org/feed.xml", before="not_reviewed",
        state="reviewed_allowed", words="reuse is allowed", reason="read whole", recorded_by_ref="user:1",
    )


def _source_switch(w, n):
    return OutsideSourceSwitch(source_key=f"source-{n}", before=False, on=True, reason="wanted", recorded_by_ref="user:1")


def _outside_round(w, n):
    return OutsideRound(number=n, begun_at=NOW, lapses_at=NOW + timedelta(hours=1))


def _round_end(w, n):
    return OutsideRoundEnd(round=w.reading_rounds[n], ended_at=NOW, whole=True)


def _round_line(w, n):
    return OutsideRoundLine(
        round=w.reading_rounds[n], source_key=f"source-{n}", lane="proposal", outcome="read", begun_at=NOW, ended_at=NOW,
    )


def _outside_record(w, n):
    return OutsideRecord(
        round=w.reading_rounds[1], source_key=f"source-{n}", lane="proposal", address="https://example.org/feed.xml",
        read_at=NOW, licence_state="reviewed_allowed", licence_review=w.licence_review,
        answer_digest="sha256:" + "a1" * 32, content_digest="sha256:" + f"{n:064x}", item_digest="sha256:" + f"{n:064x}",
        state="waiting",
    )


def _outside_contents(w, n):
    # One per record: the first takes the world's, every later one a record of its own.
    record = w.reading_record if n == 1 else w.spare_records[n]
    return OutsideContents(record=record, form="kev", total=0, packed=b"facts", digest="sha256:" + f"{n:064x}")


def _sighting(w, n):
    return OutsideSighting(round=w.reading_rounds[n], record=w.reading_record)


def _watch_draft(w, n):
    return WatchDraft(record=w.spare_records[n], about="insurance", said={"n": n}, recorded_by_ref="user:1")


def _watch_entry(w, n):
    return WatchEntry(about="insurance", said={"n": n}, recorded_by_ref="user:1")


def _incident_of_others(w, n):
    return Incident(recorded_by_ref=f"user:{n}")


def _incident_report(w, n):
    return IncidentReport(incident=w.other_incident, said={"n": n}, recorded_by_ref="user:1")


def _incident_mark(w, n):
    return IncidentMark(report=w.incident_report, issuer="example authority", number=f"EX-{n}", recorded_by_ref="user:1")


def _incident_act(w, n):
    return IncidentAct(act="facts", incident=w.other_incident, facts={"n": n}, why="read again", recorded_by_ref="user:1")


def _incident_loss(w, n):
    return IncidentLoss(
        report=w.incident_report, standing="claimed", said_by="attacker", said={"n": n}, recorded_by_ref="user:1")


def _repair_plan(w, n):
    return RepairPlan(
        deployment=w.dep, finding_ref=f"00000000-0000-4000-8000-{n:012d}", version=1, document={"n": n},
        repairs_by_ref="user:1", repairs_by_name="mends", answers_by_ref="user:2", answers_by_name="answers",
        content_digest="sha256:" + f"{n:064x}", recorded_by_ref="user:1",
    )


def _repair_plan_act(w, n):
    return RepairPlanAct(plan=w.repair_plan, act="taken_back", item=n, by_ref="user:1", by_name="ada")


def _recovery_entry(w, n):
    return RecoveryEntry(
        deployment=w.dep, finding_ref=f"00000000-0000-4000-8000-{n:012d}", part="authority", version=1, says="not_known",
        why="nobody has said", document={}, rests_on=[], content_digest="sha256:0", by_ref="user:1", by_name="ada")


def _recovery_act(w, n):
    return RecoveryAct(
        deployment=w.dep, finding_ref=f"00000000-0000-4000-8000-{n:012d}", act="step_done", subject=f"step {n}",
        document={"before_it": []}, by_ref="user:1", by_name="ada")


def _part_version(w, n):
    return PartVersion(deployment=w.dep, kind="parser", name="reports", version=f"1.{n}", recorded_by_ref="user:1")


def _result_footing(w, n):
    return ResultFooting(
        deployment=w.dep, test=f"test {n}", result={"kind": "finding", "ref": "x"},
        parts=[{"kind": "parser", "name": "reports", "version": "1.0"}], recorded_by_ref="user:1")


def _retest_owner(w, n):
    return RetestOwner(
        deployment=w.dep, owed="result", owed_ref=f"00000000-0000-4000-8000-{n:012d}", version=1, owner_ref="user:1",
        owner_name="ada", due_on="2999-01-01", recorded_by_ref="user:1")


def _said_by(w):
    return {"deployment": w.dep, "by_ref": "user:1", "by_name": "ada"}


def _of_an_incident(n):
    return {"subject_kind": "finding", "subject_ref": f"00000000-0000-4000-8000-{n:012d}"}


def _own_incident_entry(w, n):
    return OwnIncidentEntry(
        **_said_by(w), incident_ref=f"00000000-0000-4000-8000-{n:012d}", part="seen", version=1, says="not_known", why="x",
        document={}, content_digest="sha256:0")


def _attribution_entry(w, n):
    return AttributionEntry(
        **_said_by(w), **_of_an_incident(n), step="tool", version=1, says="not_known", why="x", evidence=[],
        content_digest="sha256:0")


def _attribution_yes(w, n):
    return AttributionYes(**_said_by(w), **_of_an_incident(n), what="name_a_person", why="x", until=NOW)


def _handoff_package(w, n):
    return HandoffPackage(**_said_by(w), **_of_an_incident(n), recipient="police", document={}, content_digest=f"sha256:{n}")


def _connection_list(w, n):
    return ConnectionList(
        **_said_by(w), kind="route", version=n + 1, supersedes="sha256:0", why="x", whole="yes", connections=[],
        content_digest="sha256:0")


def _connection_look(w, n):
    return ConnectionLook(**_said_by(w), kind="route", name=f"modem {n}", says="looked_at", how="x", rests_on=[])


def _incident_record_entry(w, n):
    return IncidentRecordEntry(**_said_by(w), **_of_an_incident(n), part="record", version=1, document={}, content_digest="sha256:0")


def _dependents_entry(w, n):
    return DependentsEntry(
        **_said_by(w), subject_ref=f"00000000-0000-4000-8000-{n:012d}", part="old_one_refused", version=1, says="not_known", why="x",
        document={}, content_digest="sha256:0")


def _repair_objects(w, n):
    return RepairObjects(
        **_said_by(w), finding_ref=f"00000000-0000-4000-8000-{n:012d}", version=1, objects_named=[], content_digest="sha256:0")


def _destinations_entry(w, n):
    return DestinationsEntry(
        **_said_by(w), version=n, supersedes=None if n == 1 else "sha256:0", why="x", destinations=[], content_digest="sha256:0")


def _workflow_package(w, n):
    return WorkflowPackage(
        deployment=w.dep, workflow_key="refunds", document={}, content_digest=f"sha256:{n}", read_at=NOW, by_ref="user:1", by_name="ada")


def _workflow_package_decision(w, n):
    return WorkflowPackageDecision(**_said_by(w), package_digest=f"sha256:{n}", version=1, document={}, content_digest="sha256:0")


def _watchers_expected(w, n):
    return WatchersExpected(deployment=w.dep, watchers=[], said_by_ref="user:1", said_by_name="ada")


def _heard_span(w, n):
    return HeardSpan(deployment=w.dep, watcher="camera", heard_from=NOW, heard_until=NOW, slot=n)


def _own_span(w, n):
    return OwnSpan(what="ran", heard_from=NOW, heard_until=NOW, slot=n)


def _scan_permission_default(w, n):
    return ScanPermissionDefault(
        permission="email_report", version=n, on=False, who_may="admins", was_on=False, was_locked=False,
        was_who_may="admins", changed_by_ref="user:1")


def _scan_permission_setting(w, n):
    return ScanPermissionSetting(
        subject="scan", subject_ref=uuid.UUID(int=n), permission="email_report", version=1, on=False, changed_by_ref="user:1")


def _scan_permission_use(w, n):
    return ScanPermissionUse(scan_ref=uuid.UUID(int=n), permission="email_report", on=False, level="default")


def _scan_permission_set(w, n):
    from django.utils import timezone

    return ScanPermissionSet(
        launch_id=f"athena-backend-retest-{n}", revision=1, target_host="offline.invalid", permissions={}, envelope={},
        signed_at=timezone.now())


def _contract_record(w, n):
    return ContractRecord(kind="taken_back", customer="northwind", digest=f"sha256:{n:064x}", document={}, recorded_by_ref="user:1")


def _weakened_told(w, n):
    return WeakenedGuardTold(change=uuid.UUID(int=n), act="detector_off", by_ref="user:1")


def _weakened_seen(w, n):
    return WeakenedGuardSeen(entry=f"told:{n}", by_ref="user:2")


def _outage_counts(w, n):
    return OutageCounts(
        **_said_by(w), outage_ref=f"00000000-0000-4000-8000-{n:012d}", version=1, document={}, content_digest="sha256:0")


def _money_way(w, n):
    return MoneyWay(
        **_said_by(w), way_ref=f"00000000-0000-4000-8000-{n:012d}", version=1, says="there", document={}, content_digest="sha256:0")


def _trace_store_access(w, n):
    return TraceStoreAccess(**_said_by(w), store=f"store-{n}", version=1, document={}, content_digest="sha256:0")


def _assessment_agreement(w, n):
    return AssessmentAgreement(
        **_said_by(w), engagement_ref="1", version=n, document={}, content_digest="sha256:0",
        supersedes=None if n == 1 else "sha256:0", why="" if n == 1 else "x")


def _crossover_run(w, n):
    return CrossoverRun(deployment=w.dep, case_set="orders", inputs={}, inputs_digest=f"sha256:{n}", basis="reported", recorded_by_ref="user:1")


def _handover_row(w, n):
    return HandoverRow(deployment=w.dep, what="drafted", pair="a-pair", handover=f"thread-{n}", draft={"n": n})


def _handover_refusal(w, n):
    return HandoverRefusal(deployment=w.dep, pair="a-pair", code="too_old", received="sha256:" + f"{n:064x}")


def _kept_result(w, n):
    return KeptResult(deployment=w.dep, pair="a-pair", digest="sha256:" + f"{n:064x}", answer=b"{}")


def _handover_piece(w, n):
    return HandoverPiece(
        deployment=w.dep, pair="a-pair", document="sha256:0", result="sha256:" + f"{n:064x}", kind="route_open",
        place="route", name="route", worked=True)


def _handover_allowed(w, n):
    return HandoverAllowed(deployment=w.dep, customer="a-customer", allowed=True, contract=f"MSA-{n}", by=1)


def _lesson_note(w, n):
    return LessonNote(what="held", reason=f"reason {n}", by=1)


def _repair_try(w, n):
    ref = f"00000000-0000-4000-8000-{n:012d}"
    return RepairTry(
        deployment=w.dep, finding_ref=ref, evidence_ref=ref, said={"n": n}, content_digest="sha256:0", recorded_by_ref="user:1")


def _outside_report(w, n):
    return OutsideReport(
        deployment=w.dep, form="sarif", tools=[], summary={}, line_count=1, lines=[{"says": "x"}], line_claims="f",
        content_digest="sha256:" + f"{n:064x}", file_digest="sha256:" + f"{n:064x}", file_bytes=1, recorded_by_ref="user:1",
    )


def _line_examination(w, n):
    return LineExamination(
        report=w.outside_report, line=1, result="confirmed", examined_by_ref=f"user:{n}",
        evidence=[{"kind": "finding", "ref": "00000000-0000-4000-8000-000000000000"}],
    )


#: Every append-only record outside economics: an unsaved row of it (the n-th, so
#: several can be written), the column an upsert would rewrite, and what to.
RECORDS = {
    RoleGrant: (_role_grant, "role", "admin"),
    GatewayRecord: (_gateway_record, "drafted_by_ref", "user:99"),
    GatewaySignature: (
        lambda w, n: GatewaySignature(record=w.gateway_record, envelope={}, key_id=f"key-{n}", approver="dana",
                                      received_from_ref="user:1"), "approver", "eli"),
    GatewayModeChange: (
        lambda w, n: GatewayModeChange(
            change=uuid.UUID(int=n), mode="ENFORCING", why="in_force", signed_by=["dana", "eli"], started_after=n),
        "mode", "SHADOW"),
    GatewayRouteChoice: (
        lambda w, n: GatewayRouteChoice(route=f"route-{n}", method="POST", choice="go_on", why="x", by_ref="user:1", by_name="ada"),
        "choice", "wait"),
    GatewayWatched: (
        lambda w, n: GatewayWatched(since=NOW, until=NOW, rules_digest="sha256:" + "b1" * 32, judged=n, matched={}), "judged", 99),
    RepairContract: (_repair_contract, "prohibited_effect", "nothing"),
    RepairVerification: (_repair_verification, "attack_retest", "failed"),
    ClaimFooting: (_claim_footing, "rests_on", ["00000000-0000-4000-8000-000000000000"]),
    ToolContract: (_tool_contract, "digest", "ff" * 32),
    AuthorityChain: (_authority_chain, "digest", "sha256:" + "ff" * 32),
    ApprovalVersion: (_approval_version, "digest", "ff" * 32),
    AuthorityEdgeVersion: (_edge_version, "in_force", False),
    IdentityEvidence: (_identity_evidence, "principal", "someone-else"),
    EffectReconciliationReceipt: (_reconciliation, "answer", "not_applied"),
    AchillesScanResult: (_scan_result, "scan_status", "aborted"),
    AchillesScanRefusal: (_scan_refusal, "reason", "nothing was refused"),
    # Not `state`: every derived field is refused at save unless derived, before the key is.
    # Nor `recorded_at` (SPINE SP-4): it is the time a step's recorder vouches for what the
    # step links at, which the derivation reads. The derivation reads no acceptance end
    # without an acceptance.
    RecoveryRecord: (_recovery_record, "accepted_until", NOW + timedelta(days=1)),
    IncidentScopeRevision: (_scope_revision, "reason", "nothing else was in scope"),
    FixedList: (_fixed_list, "items", [{"id": "logs", "text": "No log is needed."}]),
    ListAnswer: (_list_answer, "answer", "no"),
    # Not `basis`, nor what the inputs say: a row that is not what its inputs make is refused first.
    MeasuredRun: (_measured_run, "recorded_by_ref", "user:99"),
    OwnedList: (_owned_list, "whole", "yes"),
    AdvisoryCopy: (_advisory_copy, "records", 1_000),
    AdvisoryReading: (_advisory_reading, "counts", {"affected": 0}),
    SecretsFound: (_secrets_found, "secrets", 7),
    FindingBeginning: (_finding_beginning, "found_first_by", "us"),
    PairedRun: (_paired_run, "recorded_by_ref", "user:99"),
    FindingStatusChange: (_status_change, "to_status", "open"),
    # Nor what a collected record's document says.
    CollectedRecord: (_collected_record, "recorded_by_ref", "user:99"),
    SupplierSheet: (_supplier_sheet, "supplier", "Another Print"),
    PeopleCount: (_people_count, "reason", "nothing changed"),
    DeviceSheet: (_device_sheet, "said", {}),
    DeviceReport: (_device_report, "said", {}),
    CustomerRemovalOrder: (_removal_order, "reason", "customer_asked"),
    CustomerRemovalStep: (_removal_step, "kind", "finished"),
    CopyTable: (_copy_table, "table", {}),
    FixPromise: (_fix_promise, "words", "last month"),
    PromiseLook: (_promise_look, "saw", "it is there"),
    FailureCard: (_failure_card, "effect", "nothing went wrong"),
    OutsideLicenceReview: (_licence_review, "reason", "nothing was read"),
    OutsideSourceSwitch: (_source_switch, "on", False),
    OutsideRound: (_outside_round, "lapses_at", NOW + timedelta(days=1)),
    OutsideRoundEnd: (_round_end, "whole", False),
    OutsideRoundLine: (_round_line, "requests", 99),
    OutsideRecord: (_outside_record, "extract", "something else"),
    OutsideContents: (_outside_contents, "total", 99),
    # Both of its columns are keys: the upsert names the row's own uuid.
    OutsideSighting: (_sighting, "uuid", uuid.UUID(int=1)),
    Incident: (_incident_of_others, "recorded_by_ref", "user:9"),
    IncidentReport: (_incident_report, "said", {"n": 99}),
    IncidentMark: (_incident_mark, "number", "EX-99"),
    IncidentAct: (_incident_act, "why", "nothing was read"),
    IncidentLoss: (_incident_loss, "said", {"n": 99}),
    WatchDraft: (_watch_draft, "said", {"n": 99}),
    WatchEntry: (_watch_entry, "said", {"n": 99}),
    OutsideReport: (_outside_report, "lines", []),
    RepairPlan: (_repair_plan, "document", {"n": 99}),
    RepairPlanAct: (_repair_plan_act, "by_name", "somebody else"),
    RepairTry: (_repair_try, "said", {"n": 99}),
    HandoverRow: (_handover_row, "what", "fetched"),
    HandoverRefusal: (_handover_refusal, "code", "another_pair"),
    KeptResult: (_kept_result, "digest", "sha256:0"),
    HandoverPiece: (_handover_piece, "worked", False),
    HandoverAllowed: (_handover_allowed, "contract", "another"),
    LessonNote: (_lesson_note, "reason", "another"),
    RecoveryEntry: (_recovery_entry, "says", "open"),
    RecoveryAct: (_recovery_act, "said", "something else"),
    PartVersion: (_part_version, "version", "9.9"),
    ResultFooting: (_result_footing, "parts", []),
    RetestOwner: (_retest_owner, "owner_name", "somebody else"),
    OwnIncidentEntry: (_own_incident_entry, "says", "reached"),
    AttributionEntry: (_attribution_entry, "why", "something else"),
    AttributionYes: (_attribution_yes, "by_name", "somebody else"),
    HandoffPackage: (_handoff_package, "document", {"n": 99}),
    ConnectionList: (_connection_list, "whole", "no"),
    ConnectionLook: (_connection_look, "says", "could_not_look"),
    IncidentRecordEntry: (_incident_record_entry, "document", {"n": 99}),
    DependentsEntry: (_dependents_entry, "says", "yes"),
    RepairObjects: (_repair_objects, "objects_named", [{"n": 99}]),
    OutageCounts: (_outage_counts, "document", {"n": 99}),
    TraceStoreAccess: (_trace_store_access, "document", {"n": 99}),
    MoneyWay: (_money_way, "document", {"n": 99}),
    WorkflowPackage: (_workflow_package, "document", {"n": 99}),
    WorkflowPackageDecision: (_workflow_package_decision, "document", {"n": 99}),
    AssessmentAgreement: (_assessment_agreement, "document", {"n": 99}),
    CrossoverRun: (_crossover_run, "inputs", {"n": 99}),
    ScanPermissionDefault: (_scan_permission_default, "on", True),
    ScanPermissionSetting: (_scan_permission_setting, "on", True),
    ScanPermissionUse: (_scan_permission_use, "on", True),
    ScanPermissionSet: (_scan_permission_set, "retest", True),
    ContractRecord: (_contract_record, "words", "another"),
    WeakenedGuardTold: (_weakened_told, "detail", "another"),
    WeakenedGuardSeen: (_weakened_seen, "entry", "told:0"),
    DestinationsEntry: (_destinations_entry, "destinations", [{"n": 99}]),
    WatchersExpected: (_watchers_expected, "watchers", [{"n": 99}]),
    HeardSpan: (_heard_span, "watcher", "another"),
    OwnSpan: (_own_span, "what", "answered"),
    LineExamination: (_line_examination, "result", "not_confirmed"),
}

ECONOMICS_ROWS = (
    econ.FinancialSource, econ.FXObservation, econ.CostIndexObservation, econ.ModelInventoryEntry,
    econ.FinancialScenario, econ.ScenarioReview, econ.SensitiveOverride, econ.OverrideApproval,
    econ.OverrideRevocation,
)


@pytest.fixture
def world():
    return World()


def _stored(row):
    """Every column of ``row`` as stored, read past every refusal (the base manager)."""
    return type(row)._base_manager.filter(pk=row.pk).values().get()


def _counts():
    return {model: model._base_manager.count() for model in APPEND_ONLY}


def _label(model):
    return model.__name__


# ------------------------------------------------- the inventory, and every guard on it


def _save_refuses_a_recorded_row(model):
    save = getattr(model, "save")
    if save is models.Model.save:
        return False
    source = inspect.getsource(save)
    return "insert_only(" in source or ("not self._state.adding" in source and "raise " in source)


def test_every_append_only_record_is_in_the_inventory_and_refuses_an_upsert():
    from assurance.append_only import HistoryQuerySet

    found = {
        model
        for model in apps.get_models()
        if isinstance(model._default_manager.all(), HistoryQuerySet)
        or _save_refuses_a_recorded_row(model)
        or "append-only" in (model.__doc__ or "").lower()
    }
    assert found == set(APPEND_ONLY) | set(DOCUMENTED_NOT_GUARDED)
    for model, refusal in APPEND_ONLY.items():
        rows = model._default_manager.all()
        assert model._default_manager is model.objects, model
        assert isinstance(rows, HistoryQuerySet), model
        assert rows.refused is refusal, model


def test_every_append_only_records_base_manager_stays_djangos_plain_one():
    """The deployment's cascade and removing an operator (a stop) write through it: an
    append-only base manager would refuse the stop's SET_NULL. The edge history's too,
    whose only writer through it is the cascade."""
    for model in APPEND_ONLY:
        assert model._meta.base_manager_name is None, model
        assert type(model._base_manager) is models.Manager, model
        assert type(model._base_manager.all()) is models.QuerySet, model
    assert type(AuthorityEdgeVersion._base_manager) is models.Manager
    assert type(ApprovalVersion._base_manager) is models.Manager


# ------------------------------------------------------------------ (a) the upsert


UPSERTS = {
    "by keyword": lambda model, objs, field: model.objects.bulk_create(
        objs, update_conflicts=True, unique_fields=["id"], update_fields=[field]
    ),
    "by position": lambda model, objs, field: model.objects.bulk_create(objs, None, False, True, [field], ["id"]),
    "on a filtered queryset": lambda model, objs, field: model.objects.filter(pk__in=[o.pk for o in objs]).bulk_create(
        objs, update_conflicts=True, unique_fields=["id"], update_fields=[field]
    ),
    "asynchronously": lambda model, objs, field: async_to_sync(model.objects.all().abulk_create)(
        objs, update_conflicts=True, unique_fields=["id"], update_fields=[field]
    ),
}


@pytest.mark.parametrize("form", list(UPSERTS))
@pytest.mark.parametrize("model", list(RECORDS), ids=_label)
def test_an_upsert_of_a_recorded_row_is_refused_and_changes_nothing(world, model, form):
    _build, field, value = RECORDS[model]
    row = world.rows[model]
    before, counts = _stored(row), _counts()
    forged = model._base_manager.get(pk=row.pk)
    setattr(forged, field, value)

    with CaptureQueriesContext(connection) as sql, pytest.raises(APPEND_ONLY[model]) as refused:
        UPSERTS[form](model, [forged], field)

    assert "never rewritten" in str(refused.value) or "never edited" in str(refused.value)
    assert sql.captured_queries == [], "refused before any SQL, so the caller's transaction stays usable"
    assert _stored(row) == before
    assert _counts() == counts


@pytest.mark.parametrize("model", ECONOMICS_ROWS, ids=_label)
def test_an_economics_upsert_is_refused_with_every_bulk_create_and_changes_nothing(world, model):
    row = world.rows[model]
    before = _stored(row)
    forged = model._base_manager.get(pk=row.pk)
    for form, upsert in UPSERTS.items():
        with CaptureQueriesContext(connection) as sql, pytest.raises(econ.EconomicsRefused) as refused:
            upsert(model, [forged], "uuid")
        assert refused.value.code == "bulk_create_refused", form
        assert sql.captured_queries == [], form
        assert _stored(row) == before, form


def test_every_economics_record_refuses_an_upsert_before_any_sql():
    """Those whose rows this file does not build: the refusal reads nothing and writes
    nothing, whatever is asked."""
    for model, refusal in APPEND_ONLY.items():
        if refusal is not econ.EconomicsRewriteRefused:
            continue
        with CaptureQueriesContext(connection) as sql, pytest.raises(econ.EconomicsRefused) as refused:
            model.objects.bulk_create([model(pk=1)], update_conflicts=True, unique_fields=["id"], update_fields=["uuid"])
        assert refused.value.code == "bulk_create_refused", model
        assert sql.captured_queries == [], model


@pytest.mark.parametrize("model", list(RECORDS), ids=_label)
def test_a_plain_bulk_create_of_new_rows_still_inserts_them(world, model):
    """Appending is untouched: the edge history notes its changes this way."""
    build, _field, _value = RECORDS[model]
    row = world.rows[model]
    before = _stored(row)
    made = model.objects.bulk_create([build(world, 2), build(world, 3)])
    assert len(made) == 2 and all(r.pk is not None for r in made)
    assert model._base_manager.filter(pk__in=[r.pk for r in made]).count() == 2
    assert _stored(row) == before


@pytest.mark.parametrize("model", list(RECORDS), ids=_label)
def test_ignore_conflicts_drops_a_taken_key_and_rewrites_nothing(world, model):
    """Not refused: a row whose key is taken is dropped, the recorded row stays exactly
    as it was, and a new row beside it is inserted."""
    build, field, value = RECORDS[model]
    row = world.rows[model]
    before, count = _stored(row), model._base_manager.count()
    forged = model._base_manager.get(pk=row.pk)
    setattr(forged, field, value)
    model.objects.bulk_create([forged, build(world, 4)], ignore_conflicts=True)
    assert _stored(row) == before
    assert model._base_manager.count() == count + 1


# --------------------------------------------------------- (b) the reverse-key move


def _history_keys(model):
    return [f for f in model._meta.get_fields() if f.concrete and f.many_to_one]


def test_no_history_key_has_a_reverse_manager_that_moves_a_recorded_row():
    from assurance.append_only import HistoryForeignKey

    guarded = {}
    for model in APPEND_ONLY:
        assert not any(f.many_to_many for f in model._meta.get_fields() if f.concrete), model
        for field in _history_keys(model):
            if field.remote_field.hidden:
                assert not isinstance(field, HistoryForeignKey), (model, field.name)
                continue
            assert isinstance(field, HistoryForeignKey), (model, field.name, "a reverse accessor that moves rows")
            accessor = field.remote_field.accessor_name
            descriptor = getattr(field.related_model, accessor)
            assert type(descriptor) is HistoryForeignKey.related_accessor_class, (model, field.name)
            guarded[(model, field.name)] = accessor
    assert guarded == GUARDED


@pytest.mark.parametrize(
    ("key", "accessor"), list(REMOVED.items()), ids=[f"{model.__name__}.{name}" for model, name in REMOVED]
)
def test_a_removed_reverse_accessor_is_gone(key, accessor):
    model, name = key
    field = model._meta.get_field(name)
    assert field.remote_field.hidden and field.remote_field.related_name == "+"
    assert not hasattr(field.related_model, accessor)


def _moves(world, model, name, row):
    """Every way a reverse accessor moves ``row``, by its key ``name``: to another
    parent (``add``, bulk or not, ``set``, ``aadd``), and off its own (``remove`` and
    ``clear``, which a nullable key's accessor has)."""
    field = model._meta.get_field(name)
    accessor = GUARDED.get((model, name)) or REMOVED[(model, name)]
    parent = getattr(row, name)
    elsewhere = world.another(field.related_model)
    yield "add", lambda: getattr(elsewhere, accessor).add(row)
    yield "add one by one", lambda: getattr(elsewhere, accessor).add(row, bulk=False)
    yield "set", lambda: getattr(elsewhere, accessor).set([row])
    yield "aadd", lambda: async_to_sync(getattr(elsewhere, accessor).aadd)(row)
    if field.null and parent is not None:
        yield "remove", lambda: getattr(parent, accessor).remove(row)
        yield "clear", lambda: getattr(parent, accessor).clear()
        yield "clear one by one", lambda: getattr(parent, accessor).clear(bulk=False)


MOVABLE = [
    key for key in [*GUARDED, *REMOVED] if key[0] in RECORDS or key[0] in ECONOMICS_ROWS
]


@pytest.mark.parametrize("key", MOVABLE, ids=lambda k: f"{k[0].__name__}.{k[1]}")
def test_a_recorded_row_is_never_moved_by_a_reverse_accessor(world, key):
    model, name = key
    row = world.rows[model]
    before = _stored(row)
    for how, move in _moves(world, model, name, row):
        if key in GUARDED:
            with CaptureQueriesContext(connection) as sql, pytest.raises(APPEND_ONLY[model], match="never moved by"):
                move()
            assert sql.captured_queries == [], how
        else:
            with pytest.raises(AttributeError):
                move()
        assert _stored(row) == before, how


@pytest.mark.parametrize("key", [k for k in GUARDED if k in MOVABLE], ids=lambda k: f"{k[0].__name__}.{k[1]}")
def test_a_guarded_reverse_accessor_still_reads(world, key):
    model, name = key
    accessor = GUARDED[key]
    row = world.rows[model]
    parent = getattr(row, name)
    rows = getattr(parent, accessor)
    assert row in list(rows.all())
    assert rows.filter(pk=row.pk).count() == 1
    fetched = type(parent)._base_manager.prefetch_related(accessor).get(pk=parent.pk)
    with CaptureQueriesContext(connection) as sql:
        assert row in list(getattr(fetched, accessor).all())
    assert sql.captured_queries == [], "the prefetch serves the read"


def test_a_guarded_reverse_accessor_still_appends_a_new_row(world):
    made = world.dep.achilles_scan_refusals.create(code="tampered", reason="a new refusal")
    assert made.deployment_id == world.dep.pk
    assert world.dep.achilles_scan_refusals.filter(pk=made.pk).exists()


def test_the_repair_contracts_route_still_reads_them_through_the_accessor(world):
    """``finding.repair_contracts`` is read (and prefetched) to serve the contracts."""
    contract = world.rows[RepairContract]
    client = APIClient()
    client.force_authenticate(user=world.alice)
    answer = client.get(f"/api/assurance/findings/{world.finding.uuid}/repair-contracts/")
    assert answer.status_code == 200, answer.content
    assert contract.content_digest in answer.content.decode()


# ------------------------------------------------------------- (c) the stop


def test_removing_an_operator_nulls_every_history_column_naming_them_and_nothing_else(world):
    """Removing an operator is a stop. Named on a recorded row of every kind this file
    builds, the real route answers 204, removes the account, and the one change each
    row takes is the column naming them nulled: every other column of every row, and
    the number of rows of every append-only record, stay as they were."""
    assert stops.STOP_ROUTES["accounts:user-detail"] == {"DELETE": stops.always}
    leaver = world.leaver
    named = {}
    for model, row in world.rows.items():
        for field in _history_keys(model):
            if field.related_model is User and getattr(row, field.attname) == leaver.pk:
                named.setdefault(model, []).append(field.attname)
    assert set(named) >= {
        ApprovalVersion, AuthorityChain, RepairContract, RecoveryRecord, IncidentScopeRevision, econ.FinancialSource,
        econ.ModelInventoryEntry, econ.FinancialScenario, econ.ScenarioReview, econ.SensitiveOverride,
        econ.OverrideApproval, econ.OverrideRevocation,
    }, named
    before = {model: _stored(row) for model, row in world.rows.items()}
    counts = _counts()

    client = APIClient()
    client.force_authenticate(user=world.alice)
    client.raise_request_exception = False
    answer = client.delete(f"/api/accounts/users/{leaver.pk}/")

    assert answer.status_code == 204, answer.content
    assert not User.objects.filter(pk=leaver.pk).exists()
    for model, row in world.rows.items():
        nulled = {column: None for column in named.get(model, [])}
        assert _stored(row) == {**before[model], **nulled}, model
    assert _counts() == counts


def test_the_deployments_cascade_still_takes_its_history_and_only_its_own(world):
    """Every key here keeps its cascade, accessor or none: the deployment's delete
    takes its rows (through the base manager) and no other deployment's."""
    elsewhere = {}
    for model, (build, _field, _value) in RECORDS.items():
        row = build(world, 6)
        if model is RepairContract:
            row.finding = world._finding("fp-elsewhere", deployment=world.other)
        elif model is RepairVerification:
            row.finding = world._finding("fp-verified-elsewhere", deployment=world.other)
        elif model is ClaimFooting:
            row = _claim_footing(world, 6, _claim(world.other, 6))
        elif model is RecoveryRecord:
            row = _recovery_record(world, 6, world._finding("fp-incident-elsewhere", deployment=world.other))
        elif model is IncidentScopeRevision:
            # Another deployment's incident, its scope that deployment's own asset.
            theirs = world._finding("fp-scoped-elsewhere", deployment=world.other)
            asset = Asset.objects.create(deployment=world.other, kind=Asset.Kind.MCP_SERVER, name="crm", identifier="s")
            row = _scope_revision(world, 6, theirs, world._scope(theirs, asset))
        elif model is PromiseLook:
            row.promise = _fix_promise(world, 901)
            row.promise.deployment = world.other
            row.promise.save()
        elif model is ListAnswer:
            row.list = _fixed_list(world, 901)
            row.list.deployment = world.other
            row.list.save()
        elif model is RepairPlanAct:
            row.plan = _repair_plan(world, 902)
            row.plan.deployment = world.other
            row.plan.save()
        elif model is LineExamination:
            row.report = _outside_report(world, 902)
            row.report.deployment = world.other
            row.report.save()
        elif model is MeasuredRun:
            row = _measured_run(world, 6, world.other)
        elif model is AdvisoryReading:
            row.owned_list = _owned_list(world, 901)
            row.owned_list.deployment = world.other
            row.owned_list.save()
        elif model is FindingStatusChange:
            row.finding = world._finding("fp-moved-elsewhere", deployment=world.other)
        elif model is CollectedRecord:
            row = _collected_record(world, 6, world.other)
        elif hasattr(row, "deployment_id"):
            row.deployment = world.other
        if model is ToolContract:
            row.asset = Asset.objects.create(deployment=world.other, kind=Asset.Kind.MCP_SERVER, name="crm", identifier="x")
        row.save()
        elsewhere[model] = (row, _stored(row))
    gone = {model: row.pk for model, row in world.rows.items() if getattr(row, "deployment_id", 0) == world.dep.pk}
    gone[RepairContract] = world.rows[RepairContract].pk
    gone[RepairVerification] = world.rows[RepairVerification].pk
    gone[RecoveryRecord] = world.rows[RecoveryRecord].pk
    gone[IncidentScopeRevision] = world.rows[IncidentScopeRevision].pk
    gone[ListAnswer] = world.rows[ListAnswer].pk
    gone[LineExamination] = world.rows[LineExamination].pk
    gone[RepairPlanAct] = world.rows[RepairPlanAct].pk
    gone[AdvisoryReading] = world.rows[AdvisoryReading].pk
    gone[FindingStatusChange] = world.rows[FindingStatusChange].pk
    gone[PromiseLook] = world.rows[PromiseLook].pk
    # A role grant is an account's, and an advisory copy the installation's. An order that
    # removed a customer is of no deployment, and outlives them all. The gateway's rows are
    # of the installation too. What a scan may do names a scan or a system by its number alone.
    of_no_deployment = {
        OwnSpan, ScanPermissionDefault, ScanPermissionSet, ScanPermissionSetting, ScanPermissionUse,
        ContractRecord, WeakenedGuardTold, WeakenedGuardSeen, RoleGrant, AdvisoryCopy, CustomerRemovalOrder, CustomerRemovalStep, GatewayModeChange, *GATEWAY_ROWS,
        OutsideLicenceReview, OutsideSourceSwitch, OutsideRound, OutsideRoundEnd, OutsideRoundLine,
        OutsideRecord, OutsideSighting, OutsideContents, Incident, IncidentAct, IncidentLoss, IncidentMark, IncidentReport,
        WatchDraft, WatchEntry, LessonNote}
    assert set(gone) >= set(RECORDS) - of_no_deployment

    world.dep.delete()

    for model, pk in gone.items():
        assert not model._base_manager.filter(pk=pk).exists(), model
    for model, (row, stored) in elsewhere.items():
        assert _stored(row) == stored, model


# --------------------------------------------- the gate-attested hop still resolves


@pytest.fixture
def service(monkeypatch):
    """The observed-effect service (as in the produces-hop tests)."""
    User.objects.create_user(username="effect-service", password="x")
    monkeypatch.setenv(observed_effects.TOKEN_ENV, TOKEN)
    monkeypatch.setenv(observed_effects.USER_ENV, "effect-service")
    client = APIClient()
    client.credentials(HTTP_X_OBSERVED_EFFECT_TOKEN=TOKEN)
    return client


def _hops(chain):
    return {h["relation"]: h for h in chain["hops"]}


def _codes(hop):
    return [r["code"] for r in (hop["proven_by"] if hop["verdict"] == "proven" else hop["reasons"])]


def test_a_gate_attested_hop_still_resolves_after_every_upsert_and_move_is_attempted(service):
    """The version the gate read and signed, and the edges the graph hops read, are
    attacked by upsert and by move: each is refused, nothing changes, and the chain
    still reads proven, citing that version."""
    dep, client, permit, _ = _world()
    reading = _reading(dep)
    row, _evidence = _record(service, dep, permit, schema="v4", reading=reading)
    version = ApprovalVersion.objects.get(pk=int(reading["version"]))
    edges = list(AuthorityEdgeVersion.objects.filter(deployment=dep))
    assert edges
    before = (_stored(version), [_stored(e) for e in edges])
    elsewhere = Deployment.objects.create(name="elsewhere")
    someone = User.objects.create_user(username="someone", password="x")

    forged = ApprovalVersion._base_manager.get(pk=version.pk)
    forged.digest, forged.tools = "c3" * 32, [["mcp_server", "crm-mcp", "f0" * 32]]
    flipped = list(AuthorityEdgeVersion._base_manager.filter(pk__in=[e.pk for e in edges]))
    for edge in flipped:
        edge.in_force = not edge.in_force
    refused = {
        "the version upserted": (
            ApprovalVersionRewriteRefused,
            lambda: ApprovalVersion.objects.bulk_create(
                [forged], update_conflicts=True, unique_fields=["id"], update_fields=["digest", "tools"]
            ),
        ),
        "the version moved to another deployment": (
            ApprovalVersionRewriteRefused, lambda: elsewhere.approval_versions.add(version)
        ),
        "the version set on another deployment": (
            ApprovalVersionRewriteRefused, lambda: elsewhere.approval_versions.set([version])
        ),
        "the version given another declarer": (
            ApprovalVersionRewriteRefused, lambda: someone.declared_approval_versions.add(version)
        ),
        "the edges upserted": (
            AuthorityEdgeVersionRewriteRefused,
            lambda: AuthorityEdgeVersion.objects.bulk_create(
                flipped, update_conflicts=True, unique_fields=["id"], update_fields=["in_force"]
            ),
        ),
        "the edges moved to another deployment": (AttributeError, lambda: elsewhere.authority_edge_versions),
    }
    for why, (refusal, attempt) in refused.items():
        with pytest.raises(refusal):
            attempt()
        assert (_stored(version), [_stored(e) for e in edges]) == before, why

    chain = _chain(client, dep, permit, row)

    policy, invokes = _hops(chain)["under_policy"], _hops(chain)["invokes"]
    assert _codes(policy) == ["approval_attested_in_force_at_dispatch"], policy
    assert "contract_attested_in_force_at_dispatch" in _codes(invokes), invokes
    assert f"version {version.id}" in str(policy)
    assert chain["verdict"] == "proven", {r: _codes(h) for r, h in _hops(chain).items()}
    status, body = gate_approval.approval_in_force(dep, WF, tools=True)
    assert status == 200 and body["version"] == reading["version"] and body["digest"] == reading["digest"]


# ------------------------------------- (d) a fresh instance carrying a recorded key


@pytest.mark.parametrize("model", list(RECORDS), ids=_label)
def test_a_fresh_instance_carrying_a_recorded_key_never_overwrites_it(world, model):
    build, field, value = RECORDS[model]
    row = world.rows[model]
    before, counts = _stored(row), _counts()

    def imposter():
        made = build(world, 7)
        made.pk = row.pk
        setattr(made, field, value)
        return made

    with pytest.raises(IntegrityError), transaction.atomic():
        imposter().save()
    assert _stored(row) == before
    for asked in ({"force_update": True}, {"update_fields": [field]}):
        with CaptureQueriesContext(connection) as sql, pytest.raises(APPEND_ONLY[model]):
            imposter().save(**asked)
        assert sql.captured_queries == [], asked
    assert _stored(row) == before
    assert _counts() == counts


@pytest.mark.parametrize("model", list(RECORDS), ids=_label)
def test_a_new_row_is_still_written_by_save_and_create(world, model):
    build, _field, _value = RECORDS[model]
    saved = build(world, 8)
    saved.save()
    assert saved.pk is not None and model._base_manager.filter(pk=saved.pk).exists()
    fields = build(world, 9)
    created = model.objects.create(
        **{f.attname: getattr(fields, f.attname) for f in model._meta.concrete_fields if not f.primary_key}
    )
    assert model._base_manager.filter(pk=created.pk).exists()


# -------------------------------------------------------- (e) a rewrite in bulk


BULK_WRITES = {
    "update": lambda model, row, forged, field, value: model.objects.filter(pk=row.pk).update(**{field: value}),
    "update everything": lambda model, row, forged, field, value: model.objects.update(**{field: value}),
    "bulk_update": lambda model, row, forged, field, value: model.objects.bulk_update([forged], [field]),
    "delete": lambda model, row, forged, field, value: model.objects.filter(pk=row.pk).delete(),
    "delete everything": lambda model, row, forged, field, value: model.objects.all().delete(),
}


@pytest.mark.parametrize("write", list(BULK_WRITES))
@pytest.mark.parametrize("model", list(RECORDS), ids=_label)
def test_a_bulk_rewrite_or_delete_is_refused_and_changes_nothing(world, model, write):
    _build, field, value = RECORDS[model]
    row = world.rows[model]
    before, counts = _stored(row), _counts()
    forged = model._base_manager.get(pk=row.pk)
    setattr(forged, field, value)

    with CaptureQueriesContext(connection) as sql, pytest.raises(APPEND_ONLY[model]):
        BULK_WRITES[write](model, row, forged, field, value)

    assert sql.captured_queries == [], "refused before any SQL, so the caller's transaction stays usable"
    assert _stored(row) == before
    assert _counts() == counts


def test_a_recorded_role_grant_is_never_deleted_one_at_a_time(world):
    grant = world.rows[RoleGrant]
    before = _stored(grant)
    with pytest.raises(ValueError, match="never deleted"):
        grant.delete()
    assert _stored(grant) == before


def _set_role(by, account, role):
    client = APIClient()
    client.force_authenticate(user=by)
    client.raise_request_exception = False
    return client.patch(f"/api/accounts/users/{account.pk}/set_role/", {"role": role}, format="json")


def test_promoting_demoting_and_removing_an_operator_still_answer_and_never_rewrite_a_grant(world):
    """A promotion appends a grant through its writer (``RoleGrant.record``, an INSERT);
    a demotion (a stop) and a removal (a stop) write none and answer through the real
    routes, and every recorded grant stays as it was."""
    assert stops.STOP_ROUTES["accounts:user-set-role"]["PATCH"] is not None
    admin = world.alice
    grants = list(RoleGrant._base_manager.order_by("id").values())

    promoted = _set_role(admin, world.grantee, "admin")
    assert promoted.status_code == 200, promoted.content
    after = list(RoleGrant._base_manager.order_by("id").values())
    assert after[: len(grants)] == grants and len(after) == len(grants) + 1
    assert (after[-1]["account_pk"], after[-1]["role"], after[-1]["granted_by_pk"]) == (
        world.grantee.pk, "admin", admin.pk
    )

    demoted = _set_role(admin, world.grantee, "viewer")
    assert demoted.status_code == 200, demoted.content
    assert list(RoleGrant._base_manager.order_by("id").values()) == after

    client = APIClient()
    client.force_authenticate(user=admin)
    client.raise_request_exception = False
    removed = client.delete(f"/api/accounts/users/{world.grantee.pk}/")
    assert removed.status_code == 204, removed.content
    assert not User.objects.filter(pk=world.grantee.pk).exists()
    assert list(RoleGrant._base_manager.order_by("id").values()) == after
