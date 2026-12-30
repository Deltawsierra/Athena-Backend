"""Every table of this service, and what removing one customer does with it.

A table that is not here fails ``tests/test_one_customer_is_removed_and_the_list_says_what_stayed.py``:
a new one cannot be forgotten. What a removal does with a table is one of

    REMOVE    its rows of the customer go
    PART      some of its rows go and some stay without what they held (see its ``why``)
    KEEP      its rows of the customer stay, and ``why`` says so in the list
    SHARED    one table for everybody: no row of it is one customer's
    UNTOLD    a row of it may be the customer's, and nothing in it says so

``reach`` is the lookup from a row to its deployment, or more than one with ``|`` between. Tables
of KEEP and UNTOLD that hold text are searched for the customer's names and hosts, and the list says how many rows hold
one (``searched``).
"""

from __future__ import annotations

from dataclasses import dataclass

REMOVE, PART, KEEP, SHARED, UNTOLD = "remove", "part", "keep", "shared", "untold"


@dataclass(frozen=True)
class Kind:
    label: str  #: ``app.Model``
    said: str  #: what the list calls it
    does: str
    reach: str = ""
    why: str = ""
    searched: bool = False


def _of_a_system(names: str, reach: str) -> list[Kind]:
    return [Kind(f"assurance.{name}", _words(name), REMOVE, reach) for name in names.split()]


def _words(name: str) -> str:
    """``RetestClosureEvidence`` as "retest closure evidence"."""
    out = []
    for at, letter in enumerate(name):
        nearby = name[at - 1:at] + name[at + 1:at + 2]
        if letter.isupper() and at and any(each.islower() for each in nearby):
            out.append(" ")
        out.append(letter)
    return "".join(out).lower()


CATALOGUE: tuple[Kind, ...] = (
    # --- the customer's permissions to test, and what ran under them
    Kind(
        "pentest.Engagement", "permissions to test", KEEP,
        why="A permission to test shows that a test was allowed: whom it named, which hosts and when. How long it "
        "must be kept is for the service's owner and their counsel to say.",
    ),
    Kind(
        "pentest.PentestScan", "scans", PART,
        why="A scan that was asked to stop keeps its row, with when it was asked and what came of it, and without "
        "its target, its results and its report. A record of a stop is never removed.",
    ),
    Kind(
        "assurance.Deployment", "systems", PART,
        why="A system that is paused keeps its row, so that its pause stays. So does one with a signed claims file "
        "on record. Its name, its description and its results go.",
    ),
    Kind(
        "assurance.DecisionTransition", "changes of a recommendation", PART, "deployment",
        why="The changes of a system whose row stays are what its pause is read from. They hold no name and no "
        "finding.",
    ),
    Kind(
        "claimsfile.ClaimsFileVersion", "signed claims files", KEEP, "deployment",
        why="A signed version is kept as it was signed, because others may have been given it.",
    ),
    # --- what a system's record is made of
    *_of_a_system(
        "AboutDeployment AchillesScanRefusal AchillesScanResult ApprovalVersion ApprovedWorkflow AssessmentAgreement Asset AssuranceClaim AttributionEntry AttributionYes AuthorityChain "
        "AuthorityEdgeVersion ChainBirth ClaimEvidence ClaimFooting CollectedRecord CompanyConfirmation CompanyTotal ConnectionList ConnectionLook ConnectorBinding CopyTable CorrelationGroup CostsTogether CrossoverRun "
        "CustomerParameterSet DataBoundary DecisionDispatchDue DeclaredComponent DependentsEntry DestinationsEntry DeviceReport DeviceSheet DispatchAttempt DispatchPolicy "
        "EffectReconciliationReceipt ExposureDependencies ExposureRefresh ExposureStaleness FailureCard FigureNormalization "
        "FinancialExposureReceipt FinancialNormalizationPolicy FinancialScenario FinancialSource "
        "FinancialValidityCard Finding FindingBeginning FixPromise FixedList FrequencyEvidence GuidedAnswer GuidedConfirmation GuidedRound HandoffPackage HeardSpan IdentityEvidence IncidentRecordEntry LatentCondition LearningDecision LegalReviewOwed LossEntry LossForecast MeasuredRun MeasuredTime MoneyPlaceDecision MoneyWay "
        "OtherNames OutageCounts OutsideReport OwnIncidentEntry OwnedList PairedRun PartVersion PeopleCount PeriodConfirmation PeriodStatement PolicyWording PortfolioResult PostureBinding PriceStated RecoveryAct RecoveryEntry RemediationOption RepairList RepairObjects RepairPlan RepairTry ResultFooting RetestOwner RetestRequirement ScenarioBuild ScenarioOccurrence "
        "SecretsFound ServedRouteNote SimulationCharts SimulationResult StatedConfirmation SupplierSheet TailReading ToleranceLine ToolContract ToolContractBinding TraceStoreAccess Unknown ValueFromTest WatchersExpected WorkflowChainOutcome WorkflowPackage WorkflowPackageDecision",
        "deployment",
    ),
    *_of_a_system(
        "Evidence FindingStatusChange IncidentScopeRevision RecoveryReceipt RecoveryRecord RemediationEvent RepairContract "
        "RepairVerification RetestCheck RetestClosureEvidence",
        "finding__deployment",
    ),
    *_of_a_system("ClaimAuditWeighing ClaimEvent MaterialityDecision", "claim__deployment"),
    *_of_a_system("CausalEffect LossEvent ScenarioReview SensitiveOverride", "scenario__deployment"),
    *_of_a_system("FinancialParameter", "scenario__deployment|parameter_set__deployment"),
    *_of_a_system("EffectFinding", "effect__scenario__deployment"),
    *_of_a_system("LossComponent", "loss_event__scenario__deployment"),
    *_of_a_system("OverrideApproval OverrideRevocation", "override__scenario__deployment"),
    *_of_a_system(
        "CostIndexObservation FXObservation FinancialSourceFetch FinancialSourceRecords", "source__deployment"
    ),
    *_of_a_system("FinancialSourceTrustRaise", "from_version__deployment"),
    *_of_a_system("ListAnswer", "list__deployment"),
    *_of_a_system("LineExamination", "report__deployment"),
    *_of_a_system("RepairPlanAct", "plan__deployment"),
    *_of_a_system("PromiseLook", "promise__deployment"),
    *_of_a_system("AdvisoryReading", "owned_list__deployment"),
    *_of_a_system("ClosureEvidenceForward", "record__finding__deployment"),
    # --- what was handed over between this service and the one that tries to get through
    *(
        Kind(f"handovers.{name}", said, REMOVE, "deployment")
        for name, said in (
            ("Row", "what happened to each handover"),
            ("Refusal", "handovers that were not taken"),
            ("KeptResult", "signed scan results a handover names"),
            ("Reading", "how far the other side of a pair was read"),
            ("Piece", "what each try showed, in a few closed words"),
            ("Allowed", "whether what was tried may count for others"),
        )
    ),
    Kind(
        "assurance.OwnSpan", "when this service itself answered", SHARED,
        why="It is about this service and names nobody. Each row lapses after forty days.",
    ),
    Kind(
        "handovers.Turn", "the lock of the handovers", SHARED,
        why="It says whose turn it is to write, and names nobody.",
    ),
    Kind(
        "handovers.LessonNote", "lessons an administrator held", KEEP, searched=True,
        why="A lesson counts several customers together and names none. The reason is what the administrator typed.",
    ),
    *(
        Kind(
            f"assurance.{name}", said, KEEP, searched=True,
            why="It says who allowed a scan what, when and why, and names a scan, a system or a customer by its "
            "number alone. The reason is what a person typed.",
        )
        for name, said in (
            ("ScanPermissionDefault", "what every scan may do"),
            ("ScanPermissionSetting", "what one scan, one system or one customer may do"),
            ("ScanPermissionUse", "what a scan was answered when it asked"),
        )
    ),
    Kind(
        "assurance.ScanPermissionSet", "what the engine was told a scan may do", KEEP, searched=True,
        why="It is the signed proof of what one test was allowed. It names the host that was tested and no customer.",
    ),
    Kind(
        "assurance.ContractRecord", "what a customer's signed contract allows, and what it took back", KEEP, searched=True,
        why="It is the signed proof of what was agreed, and of what was taken back. It has to be there after the customer is "
        "gone, to show that its systems were tested with its consent.",
    ),
    *(
        Kind(
            f"assurance.{name}", said, KEEP, searched=True,
            why="It says who weakened one of this service's own guards and who looked. It names our people and no customer.",
        )
        for name, said in (
            ("WeakenedGuardTold", "guards somebody weakened from a console"),
            ("WeakenedGuardSeen", "who looked at a weakened guard"),
        )
    ),
    Kind(
        "assurance.ScanSignIn", "sign-ins of scans whose start is not known yet", KEEP,
        why="It is encrypted and names a scan by its number. It goes by itself with the scan's first answer, and at the "
        "latest with the end of its testing window.",
    ),
    # --- the records of stops
    *(
        Kind(
            label, said, KEEP, searched=True,
            why="A record of a stop is never removed. A stop names an engine and not a customer.",
        )
        for label, said in (
            ("failsafe.FailsafeCommand", "signed stop orders"),
            ("failsafe.FailsafeStopMark", "stops in force"),
            ("failsafe.FailsafeAuditEvent", "the log of stops"),
            ("pentest.PollingEngine", "engines that ask for their stop orders"),
        )
    ),
    Kind(
        "pentest.EngagementStop", "stops of everything of an engagement", KEEP, searched=True,
        why="A record of a stop is never removed. It names an engagement by its number and no customer.",
    ),
    # --- who did what, and what lapses by itself
    Kind(
        "audit.AuditLog", "the log of who did what", KEEP, searched=True,
        why="The log says who did what, for every customer at once.",
    ),
    Kind(
        "admin.LogEntry", "the admin pages' own log", KEEP, searched=True,
        why="The log says who changed what on the admin pages.",
    ),
    Kind(
        "idempotency.IdempotencyRecord", "answers kept for a repeated request", KEEP, searched=True,
        why="Without it a request sent again would be carried out again. Each lapses by itself after a short time.",
    ),
    Kind(
        "accounts.CustomUser", "accounts", KEEP, searched=True,
        why="An account is removed on the accounts page. That ends its access at once and is an act of its own.",
    ),
    Kind(
        "accounts.RoleGrant", "who held which right", KEEP, searched=True,
        why="It says who was allowed to do what, and when.",
    ),
    Kind(
        "accounts.ProviderIdentity", "which account a person of the identity provider signs in to", KEEP, searched=True,
        why="It is about an account. An administrator ends it with the provider_identity command.",
    ),
    *(
        Kind(label, said, KEEP, searched=True, why="It says who turned the gateway's blocking on or off, on what grounds and "
             "when, for every customer at once.")
        for label, said in (
            ("safety.GatewayModeChange", "changes of whether the gateway blocks"),
            ("audit.GatewayRecord", "records that let the gateway block"),
            ("audit.GatewaySignature", "signatures on those records"),
            ("audit.GatewayRouteChoice", "what each route does while the gateway gets no answer"),
            ("audit.GatewayWatched", "what the gateway saw before it blocked"),
        )
    ),
    Kind(
        "assurance.CustomerRemovalOrder", "removal orders", KEEP,
        why="It shows what was ordered. It holds ids and no name.",
    ),
    Kind(
        "assurance.CustomerRemovalStep", "what became of removal orders", KEEP,
        why="It shows what was done. It holds ids, counts and digests.",
    ),
    # --- rows that may be the customer's and do not say so
    *(
        Kind(
            label, said, UNTOLD, searched=True,
            why="A row belongs to the account that made it and names no customer.",
        )
        for label, said in (
            ("detection.ThreatDetection", "uploaded logs' results"),
            ("detection.CVEClassifyResult", "flaw lookups"),
            ("detection.ReportEmailLog", "reports sent by mail"),
        )
    ),
    # --- one table for everybody, that a person writes into
    *(
        Kind(label, said, KEEP, searched=True, why="A row stands for every customer at once and belongs to none.")
        for label, said in (
            ("assurance.LegalObligation", "legal obligations"),
            ("assurance.ModelInventoryEntry", "our own models"),
            ("assurance.Provider", "providers"),
            ("assurance.ProviderAssertion", "what providers say"),
        )
    ),
    # What happened to others and what changed outside: an admin types what reports and notices say, and no row names a system.
    *(
        Kind(label, said, KEEP, searched=True, why="A row stands for every customer at once and belongs to none.")
        for label, said in (
            ("assurance.Incident", "incidents that happened to others"),
            ("assurance.IncidentReport", "reports of those incidents"),
            ("assurance.IncidentMark", "case numbers of those reports"),
            ("assurance.IncidentAct", "what was done with those entries"),
            ("assurance.IncidentLoss", "amounts those reports state"),
            ("assurance.OutsideLicenceReview", "licence reviews of outside sources"),
            ("assurance.WatchDraft", "outside changes that wait for a person"),
            ("assurance.WatchEntry", "published changes of insurance and duties to report"),
            ("assurance.OutsideValue", "published prices, rates and statistics"),
            ("assurance.StartingRelease", "releases of starting values, made from what happened to others"),
            ("assurance.StartingReleaseAct", "who confirmed or withdrew such a release"),
        )
    ),
    # --- one table for everybody, that this service fills itself
    *(
        Kind(label, said, SHARED)
        for label, said in (
            ("assurance.AssuranceInstallation", "this installation"),
            ("assurance.AssuranceInstallationId", "this installation's id"),
            ("assurance.AdvisoryCopy", "copies of public advisories"),
            ("assurance.OutsideSourceSwitch", "outside sources switched on or off"),
            ("assurance.OutsideRound", "rounds of outside reading"),
            ("assurance.OutsideRoundEnd", "ends of those rounds"),
            ("assurance.OutsideRoundLine", "what became of each source in a round"),
            ("assurance.OutsideRecord", "what was read from outside"),
            ("assurance.OutsideSighting", "what was read again unchanged"),
            ("assurance.RangePractice", "a person's own practice in giving ranges, of general knowledge"),
            ("assurance.OutsideContents", "the facts of answers that were read whole"),
            ("safety.SignInCount", "sign-in counts"),
            ("safety.WorkTaken", "counts of costly work"),
            ("safety.UsedStatement", "digests of the provider's sign-in statements that were used"),
            ("auth.Group", "groups"),
            ("auth.Permission", "permissions"),
            ("contenttypes.ContentType", "content types"),
            ("sessions.Session", "sign-in sessions"),
            ("token_blacklist.BlacklistedToken", "withdrawn sign-in tokens"),
            ("token_blacklist.OutstandingToken", "sign-in tokens"),
        )
    ),
)

BY_LABEL = {kind.label: kind for kind in CATALOGUE}

#: Tables of the frameworks below, which an installation may leave out.
MAY_BE_ABSENT = frozenset({
    "admin.LogEntry", "sessions.Session", "token_blacklist.BlacklistedToken", "token_blacklist.OutstandingToken",
})

#: Signed papers whose digest the list keeps, so that the customer can still show that the
#: one in their hands is the one this service issued.
SIGNED = ("assurance.FinancialExposureReceipt", "assurance.RecoveryReceipt")

#: What no removal here reaches, and the list always says.
BEYOND = (
    "The engines that did the work keep records of their own: give them the run ids in this list.",
    "The console keeps a client, its tests and its findings of its own.",
    "Tickets, log lines and mails that were sent stay where they were sent.",
    "Backups made before this order still hold what was removed. Put none of them back without this list at hand.",
    "The server's own log files are not read.",
)
