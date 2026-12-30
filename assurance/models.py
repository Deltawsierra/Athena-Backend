"""The Athena assurance data model — the system of record.

Phase 0.1 of the reconciled Athena roadmap. Before this, a finding existed only
as an untyped dict inside ``PentestScan.engine_response`` (raw engine JSON), and
structured findings lived separately in the dashboard's own store. There was no
shared ``Finding`` / ``Evidence`` / ``Provider`` / ``Deployment`` / ``Asset``
model, so every assurance feature had to be built twice and the "Assurance Graph"
had nothing coherent to sit on.

These models make the Django control-plane the single source of truth: a
completed scan's engine response is ingested (see ``assurance.ingest``) into
structured, queryable rows that carry the full finding schema the product needs
— impact, ownership, lifecycle status, retest flag, control mapping — and every
conclusion is graded by *how strongly it is known* via the evidence
classification taxonomy. Django still does not execute scans; the CyberEngine
remains the thing that scans. This is where its output becomes durable assurance.
"""

from __future__ import annotations

import uuid

from django.conf import settings
from django.db import models, router, transaction
from django.db.models import Q
from django.utils import timezone
from mythos_core import evidence as core_evidence
from mythos_core import status as core_status

from . import composition
from .append_only import HistoryForeignKey, HistoryQuerySet, insert_only
from .advisories import models as advisory_models  # noqa: F401 -- the advisory tables are this app's
from .customer_data import models as customer_data_models  # noqa: F401 -- a removal order's tables are this app's
from .economics import models as economics_models  # noqa: F401 -- Economic Exposure's models are this app's
from .contracts import models as contract_models  # noqa: F401 -- the register of contracts is this app's
from .economics import first_models as economics_first_models  # noqa: F401 -- the tables of a first answer are this app's
from .economics.reading import models as reading_models  # noqa: F401 -- the reading desk's tables are this app's
from .economics.reading import incident_models  # noqa: F401 -- the collection of incidents' tables are this app's
from .economics.reading import starting_models  # noqa: F401 -- outside values and starting values are this app's
from .economics.reading import watch_models  # noqa: F401 -- the tables of the two watches are this app's
from .records import models as record_models  # noqa: F401 -- the assurance records' tables are this app's
from .scan_permissions import models as scan_permission_models  # noqa: F401 -- what a scan may do: its tables are this app's
from .watching import models as watching_models  # noqa: F401 -- the tables of who was heard are this app's
from .weakened import models as weakened_models  # noqa: F401 -- the list of weakened guards is this app's

# ---------------------------------------------------------------------------
# Shared vocabularies
# ---------------------------------------------------------------------------

# Cyber-physical / exposure severity, weakest to strongest. Matches the taxonomy
# the engine and the PentestScan verdict use, so a badge, a PDF, and a Finding
# row never disagree about how severe something is.
SEVERITY_INFO = "info"
SEVERITY_LOW = "low"
SEVERITY_MEDIUM = "medium"
SEVERITY_HIGH = "high"
SEVERITY_CRITICAL = "critical"
SEVERITY_CHOICES = (
    (SEVERITY_INFO, "Info"),
    (SEVERITY_LOW, "Low"),
    (SEVERITY_MEDIUM, "Medium"),
    (SEVERITY_HIGH, "High"),
    (SEVERITY_CRITICAL, "Critical"),
)
SEVERITY_ORDER = (SEVERITY_INFO, SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH, SEVERITY_CRITICAL)


def severity_rank(severity: str) -> int:
    try:
        return SEVERITY_ORDER.index((severity or "").strip().lower())
    except ValueError:
        return 0


class EvidenceClass(models.TextChoices):
    """How strongly a conclusion is actually known — the discipline that keeps
    Mythos from turning assumptions into facts. Declared strongest to weakest;
    :func:`evidence_strength` gives the ordinal so a caller can take the *weakest*
    evidence behind a finding as its honest confidence floor. The classes, their
    order, their strengths and their qualitative readings are mythos-core's
    (:mod:`mythos_core.evidence`); these are the same names as this app's choices."""

    TECHNICALLY_VERIFIED = "technically_verified", "Technically verified"
    CONFIGURATION_VERIFIED = "configuration_verified", "Configuration verified"
    DOCUMENT_SUPPORTED = "document_supported", "Document supported"
    CONTRACTUALLY_STATED = "contractually_stated", "Contractually stated"
    VENDOR_ASSERTED = "vendor_asserted", "Vendor asserted"
    PARTIALLY_VERIFIED = "partially_verified", "Partially verified"
    UNKNOWN = "unknown", "Unknown"
    NOT_DOCUMENTED = "not_documented", "Not documented"


# ONE evidence vocabulary (roadmap P2.7). This app used to keep its own copy of the
# evidence-class ladder -- the order of the classes, their qualitative words, and,
# in assurance.claims, a strength of max(0.1, 1.0 - 0.12 * rank) -- a second
# mapping from evidence to strength that no reader of mythos-core would find. The
# ladder is mythos-core's now (mythos_core.evidence, Mythos-Core#31): the order of
# the classes (EVIDENCE_CLASSES), each one's rank (evidence_class_rank), its
# ordinal strength (strength_from_evidence_class) and its qualitative reading
# (QUALITATIVE_LABELS), written out once there as a table. Every reading here goes
# to that module at the moment it is taken, so this app and every engine that reads
# the table rank a class the same way.
#
# The qualitative reading -- Observed / Reproduced / Inferred / Hypothesized /
# Unknown, the words of research and training material -- is a reading of the
# ordinal model, which is canonical: what the code computes with, what the
# weakest-link rule ranks, and what a receipt records. It maps one way only, and
# deliberately not one-to-one: "Observed" is what Mythos saw for itself, "Inferred"
# what it was told, and "Reproduced" has no class of its own, because reproduction
# is a property of how a finding was established, not of its evidence class.


def __getattr__(name: str):
    """The two names this module used to define as its own copies of the table,
    read from mythos-core at the moment they are asked for (PEP 562), so neither is
    ever a copy:

    - ``EVIDENCE_STRENGTH_ORDER``: the classes strongest to weakest, as this app's
      choices (index = strength ordinal, 0 is strongest). For iterating the classes
      in order; the rank itself is :func:`evidence_strength`, and the assurance
      policy pins the core's own tuple (assurance.policy).
    - ``QUALITATIVE_EVIDENCE_LABELS``: the core's read-only class -> reading table.

    Read here rather than when Django loads this app: a mythos-core older than the
    table (Mythos-Core#31) then fails where the table is read, and the suite's pin
    guard (tests/conftest.py) still gets to say which core was loaded and which one
    is pinned."""
    if name == "EVIDENCE_STRENGTH_ORDER":
        return tuple(EvidenceClass(value) for value in core_evidence.EVIDENCE_CLASSES)
    if name == "QUALITATIVE_EVIDENCE_LABELS":
        return core_evidence.QUALITATIVE_LABELS
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def qualitative_evidence_label(classification: str) -> str:
    """The qualitative reading of an evidence class, for prose and curricula, from
    mythos-core's table (:func:`mythos_core.evidence.qualitative_label`).

    Unrecognised input reads as "Unknown" -- the same direction
    :func:`evidence_strength` fails in, so a label nobody defined never reads as a
    stronger claim than the evidence supports.
    """
    return core_evidence.qualitative_label(classification)


def evidence_strength(classification: str) -> int:
    """Ordinal for an evidence class (0 = strongest), from mythos-core's table
    (:func:`mythos_core.evidence.evidence_class_rank`), read at every call. Unknown
    values sort weakest so an unrecognised label never reads as strong evidence."""
    return core_evidence.evidence_class_rank(classification)


# ---------------------------------------------------------------------------
# Provider
# ---------------------------------------------------------------------------


class Provider(models.Model):
    """A third-party AI or infrastructure provider a deployment relies on.

    Phase 0 keeps this minimal — an identity plus the provider-declared facts we
    can already record. Phase 1.5 (Provider Assurance Profile) grows it into a
    structured per-provider profile (region / retention / logging / training) with
    an evidence class on each field. What matters now is that a provider is a real
    row an Asset can point at, not a string repeated across findings."""

    class Kind(models.TextChoices):
        MODEL_PROVIDER = "model_provider", "Model provider"
        GATEWAY = "gateway", "AI gateway"
        EMBEDDING = "embedding", "Embedding provider"
        VECTOR_DB = "vector_db", "Vector database"
        OBSERVABILITY = "observability", "Observability / logging"
        CLOUD = "cloud", "Cloud"
        OTHER = "other", "Other"

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    name = models.CharField(max_length=200)
    kind = models.CharField(max_length=32, choices=Kind.choices, default=Kind.OTHER)
    # Provider-declared facts (what they say; not yet independently measured).
    region = models.CharField(max_length=120, blank=True)
    notes = models.TextField(blank=True)
    # How strongly what we hold about this provider is known.
    evidence_class = models.CharField(
        max_length=32, choices=EvidenceClass.choices, default=EvidenceClass.VENDOR_ASSERTED
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(fields=["name", "kind"], name="uq_provider_name_kind"),
        ]

    def __str__(self) -> str:
        return f"{self.name} ({self.get_kind_display()})"


# ---------------------------------------------------------------------------
# ProviderAssertion — a graded fact in a provider's assurance profile
# ---------------------------------------------------------------------------


class ProviderAssertion(models.Model):
    """One graded fact about a provider's assurance posture — the Provider
    Assurance Profile (Phase 1.5).

    A provider's posture is **declared, not measured**: nothing scans a vendor's
    data handling, so each fact (where it processes data, how long it retains it,
    what it logs, whether it trains on customer data) is a *claim* until evidence
    backs it. Every assertion therefore carries its own
    :class:`EvidenceClass` — ``vendor_asserted`` by default (they told us),
    upgraded to ``document_supported`` or ``contractually_stated`` when a report
    or DPA is on file. This is the evidence taxonomy applied *per field*, so a
    profile never reads as fact what is only a claim, and the weakest link is
    visible rather than averaged away."""

    class Field(models.TextChoices):
        REGION = "region", "Data region"
        DATA_RETENTION = "data_retention", "Data retention"
        LOGGING = "logging", "Logging"
        TRAINS_ON_DATA = "trains_on_data", "Trains on customer data"
        SUBPROCESSORS = "subprocessors", "Subprocessors"
        CERTIFICATIONS = "certifications", "Certifications"
        DPA = "dpa", "Data-processing agreement"

    class Source(models.TextChoices):
        VENDOR_DOC = "vendor_doc", "Vendor documentation"
        CONTRACT = "contract", "Contract / DPA"
        SELF_DECLARED = "self_declared", "Self-declared"
        MEASURED = "measured", "Independently measured"

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    provider = models.ForeignKey(
        Provider, on_delete=models.CASCADE, related_name="assertions"
    )
    field = models.CharField(max_length=32, choices=Field.choices)
    # The asserted value, in the vendor's own words: "us-east-1", "30 days",
    # "No — zero-retention endpoint", "SOC 2 Type II".
    value = models.TextField(blank=True)
    # How strongly this particular fact is known. Defaults to a vendor assertion.
    evidence_class = models.CharField(
        max_length=32, choices=EvidenceClass.choices, default=EvidenceClass.VENDOR_ASSERTED
    )
    source = models.CharField(
        max_length=32, choices=Source.choices, default=Source.SELF_DECLARED, blank=True
    )
    notes = models.TextField(blank=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="provider_assertions",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["provider", "field"]
        constraints = [
            models.UniqueConstraint(
                fields=["provider", "field"], name="uq_provider_assertion_provider_field"
            ),
        ]

    #: The strongest evidence class an assertion from each source can carry into a
    #: claim (#343), whatever it is labelled. What the source can prove, not what it
    #: says: only an independent measurement observes a configuration, so only
    #: ``measured`` reaches the verified grades; a contract proves what was
    #: contractually stated; a document on file supports a fact without observing
    #: it; and a self-declared fact -- or one whose source nobody recorded -- is the
    #: vendor's word, however it is labelled. A label weaker than the ceiling is
    #: kept as it is: a source never raises a label.
    SOURCE_CEILING = {
        Source.MEASURED: EvidenceClass.TECHNICALLY_VERIFIED,
        Source.CONTRACT: EvidenceClass.CONTRACTUALLY_STATED,
        Source.VENDOR_DOC: EvidenceClass.DOCUMENT_SUPPORTED,
        Source.SELF_DECLARED: EvidenceClass.VENDOR_ASSERTED,
        "": EvidenceClass.VENDOR_ASSERTED,
    }

    #: Whether each source is independent of the vendor the assertion is about. Only a
    #: measurement is: the vendor's documentation is what it publishes about itself, a
    #: contract is what it undertakes to do, and a self-declared fact is what it says.
    #: Each is evidence of its own class (:attr:`SOURCE_CEILING`), and none is anybody
    #: else having seen that it is so. A source not in the table, or none on record, is
    #: not independent.
    SOURCE_INDEPENDENT = {
        Source.MEASURED: True,
        Source.CONTRACT: False,
        Source.VENDOR_DOC: False,
        Source.SELF_DECLARED: False,
        "": False,
    }

    def __str__(self) -> str:
        return f"{self.provider.name}: {self.get_field_display()} = {self.value[:40]}"

    @property
    def effective_evidence_class(self) -> str:
        """The evidence class this assertion carries into a claim: its label, capped
        at what its source can prove (:attr:`SOURCE_CEILING`). A source not in the
        table is no better than the vendor's word."""
        ceiling = EvidenceClass(self.SOURCE_CEILING.get(self.source or "", EvidenceClass.VENDOR_ASSERTED)).value
        if evidence_strength(self.evidence_class) >= evidence_strength(ceiling):
            return self.evidence_class
        return ceiling

    @property
    def declared_evidence_class(self) -> str:
        """The label the assertion was given, as given -- what the source SAID it is.

        Only for echoing what was declared beside :attr:`effective_evidence_class`,
        and for fingerprinting the declaration. Never for a judgment: a posture, a
        gap, a weakest link, a "verified" or "independently evidenced" flag reads the
        effective class, or a vendor's word relabelled reads as an observation
        (#343; ``tests/test_every_reader_takes_the_capped_evidence_class.py`` fails
        on any other read of the raw label)."""
        return self.evidence_class


# ---------------------------------------------------------------------------
# Deployment — the AI system under assurance (the sellable unit)
# ---------------------------------------------------------------------------

#: The Deployment columns the decision refresh owns. They have ONE writer:
#: `assurance.revision.accept_transition` (the decision and its revision) and the
#: keyring stamp `assurance.decision.recompute_decision` writes beside it, both
#: QuerySet updates under the row lock. A model save never writes them to a stored
#: row -- see `Deployment.save`.
DECISION_OWNED_FIELDS = frozenset(
    {"decision", "decision_revision", "decision_keyring", "decision_valid_until", "decision_policy"}
)


class DecisionColumnWriteRefused(ValueError):
    """A save named a column only the decision refresh writes.

    Refused rather than quietly dropped: a caller that asked for the decision to be
    written and got a save that wrote nothing would go on believing it had set it.
    The decision is moved by recomputing it (`decision.recompute_decision`, which a
    pause goes through as well) or, for a decision already computed elsewhere, by
    `revision.accept_transition` -- each of which records the move it makes.
    """


class Deployment(models.Model):
    """One AI system under assurance — the unit a customer contract expands on
    ("AI systems under assurance", not scan counts).

    A deployment gathers the findings, evidence, assets, and the single
    deployment decision for one system in one environment. It is the anchor the
    Assurance Graph will hang nodes off, and the row the dashboard's Deployments
    page reads."""

    class Environment(models.TextChoices):
        DEV = "dev", "Development"
        STAGING = "staging", "Staging"
        PRODUCTION = "production", "Production"
        OTHER = "other", "Other"

    # The six-state deployment decision (Mythos shared vocabulary). Distinct from
    # a scan's status; this is the standing recommendation for the whole system,
    # completing the four PentestScan verdicts with the two the roadmap adds.
    class Decision(models.TextChoices):
        READY = "ready", "Ready"
        READY_RESTRICTED = "ready_restricted", "Ready with restrictions"
        NEEDS_MORE_EVIDENCE = "needs_more_evidence", "Requires additional evidence"
        # Coverage of the SYSTEM, not strength of the evidence: parts of the
        # deployment were never assessed at all, so every fact gathered can be
        # genuine and the assessment still be incomplete. Distinct from
        # NEEDS_MORE_EVIDENCE, which is about how well the assessed parts are
        # known -- there the subject is known and the evidence is thin; here the
        # subject was never examined, which is the wider gap of the two.
        AUDIT_INCOMPLETE = "audit_incomplete", "Audit incomplete"
        NEEDS_REMEDIATION = "needs_remediation", "Requires remediation"
        NOT_RECOMMENDED = "not_recommended", "Not recommended"
        PAUSED = "paused", "Deployment paused"

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    name = models.CharField(max_length=255)
    environment = models.CharField(
        max_length=32, choices=Environment.choices, default=Environment.PRODUCTION
    )
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="owned_deployments",
    )
    # The authorisation this system is assessed under, when one applies. Reuses
    # the existing engagement/scope model rather than inventing a second one.
    engagement = models.ForeignKey(
        "pentest.Engagement",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="deployments",
    )
    description = models.TextField(blank=True)
    # The current standing decision. Nullable: a deployment with no assessment yet
    # has no decision, and an absent decision is never READY.
    decision = models.CharField(
        max_length=32, choices=Decision.choices, null=True, blank=True, db_index=True
    )
    # The monotonic revision of the decision above (Phase 2 item 5). It advances
    # by one on every ACCEPTED transition and never otherwise, so a consumer can
    # fence its reads: "I acted on revision 7" is checkable, "I acted on
    # not_recommended" is not, because the same value can be reached, left and
    # reached again.
    #
    # It exists because the decision and the claims behind it are separate rows.
    # A reader that takes them in two queries can catch the decision from after a
    # transition and the claims from before it -- a torn read that looks like a
    # perfectly ordinary answer. The revision is what makes the seam visible; see
    # `assurance.revision`.
    decision_revision = models.PositiveBigIntegerField(default=0, db_index=True)
    # Which outcome keyring the stored decision was computed under: a fingerprint of
    # the trusted keys (see `observed_outcomes.keyring_fingerprint`), "" when none was
    # configured, NULL when the stored decision predates the signed-outcome rule.
    #
    # The keyring is the one input to the decision that changes without a write to
    # this database -- an operator withdraws a key by editing a file -- so nothing
    # recomputed on it, and a READY resting on a withdrawn key's signature went on
    # being reported by the receipt while the live rule said needs_more_evidence.
    # Recording it lets a reader of the stored decision see that it is stale and
    # reconcile it (`decision.current_decision`), and lets the upgrade find the
    # decisions still computed under the old rule (NULL) however many times
    # `migrate` is run.
    decision_keyring = models.CharField(
        max_length=64, null=True, blank=True, default=None, editable=False
    )
    # The first moment the stored decision stops being the one its inputs imply
    # without any write: the earliest lapse of a risk accepted on it. Like the
    # keyring, time moves the decision where no write does, so the decision that
    # wrote this records when it goes stale and `decision.current_decision`
    # recomputes it at the first read after. NULL when nothing about it expires.
    decision_valid_until = models.DateTimeField(null=True, blank=True, default=None, editable=False)
    # Which rules the stored decision was computed under, and at which revision:
    # the policy pin (`assurance.policy.policy_pin`), whose document names every cap
    # the decision applies, then `@r` and the revision the decision stood at when
    # they computed it (`decision.policy_stamp`). NULL when the stored decision
    # predates the stamp. A release that changes a rule moves the pin, and the stored
    # decisions computed under the old one are recomputed -- at migrate (the
    # post-migrate receiver) and at the first publishing read
    # (`decision.current_decision`) -- rather than published under rules that no
    # longer hold. The revision tells apart a decision a writer that does not stamp
    # moved since: the release before this one, still writing mid-rollout, moves the
    # revision and not the stamp, and what it computed under its rules is recomputed
    # the same way. Without it every rule change needed a migration that wrote a
    # decision column behind the transition log, which nothing but the refresh may do.
    # While a refresh reads the watches of a decision another writer left, it holds
    # that refresh's claim instead (`decision._claim_for_this_release`): a token no
    # stamp reads as, which every other recompute replaces.
    decision_policy = models.CharField(max_length=80, null=True, blank=True, default=None, editable=False)
    # Did the scan this decision rests on stop before it finished? Set by the
    # ingest from the engine's own `scan_incomplete` marker, and read as a cap by
    # `assurance.decision`: a deployment whose latest evidence is partial cannot
    # be READY, because the scanners that did not run are the ones that would
    # have found the rest. Persisted rather than passed, so a later recompute
    # from anywhere else cannot quietly restore the clean answer. Cleared by the
    # first scan that runs to completion.
    evidence_incomplete = models.BooleanField(
        default=False,
        help_text="The latest ingested scan stopped before it finished, so this "
                  "deployment's decision rests on partial evidence.",
    )
    # When a scan last ran to completion against this deployment. Null means no
    # scan has finished, which is what "not yet assessed" actually means. With it
    # set, a deployment with nothing open is genuinely READY rather than
    # unassessed -- a clean scan is a result, and the best one a customer gets.
    # Distinct from `evidence_incomplete`: a later stopped scan caps the decision
    # without erasing the fact that an earlier one finished.
    last_complete_scan_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="When a scan last ran to completion against this deployment.",
    )
    # The latest scan's own statement of which checks it ran -- the engine's
    # coverage manifest, stored verbatim. The second axis of coverage, and the
    # one no amount of asset bookkeeping can supply: `Asset.assessed_at` records
    # that something assessed a component, and says nothing about which
    # questions were asked of it. A deployment where every declared component
    # was assessed, by an engine that never ran the TLS check because the target
    # was cleartext and never ran the IDOR check because no credentials were
    # configured, reads COMPLETE on the asset axis alone.
    #
    # Empty means no engine has reported its checks -- never "every check ran",
    # which is the reading that would make this decorative.
    check_coverage = models.JSONField(
        default=dict,
        blank=True,
        help_text="The latest scan's coverage manifest: which checks ran, which "
                  "did not, and why. Empty means none was reported.",
    )
    check_coverage_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="When the stored check coverage was reported.",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        indexes = [models.Index(fields=["environment"])]

    def __str__(self) -> str:
        return f"{self.name} [{self.get_environment_display()}]"

    def save(self, *, force_insert=False, force_update=False, using=None, update_fields=None):
        """Save the row -- and never, over a stored row, its decision columns.

        The stored decision has one writer, the refresh (:data:`DECISION_OWNED_FIELDS`).
        A plain save writes every column from the instance, and an instance held
        across a refresh holds the decision from before it. That was reachable by
        the most ordinary sequence there is: a shell session held a READY
        deployment at revision N and recorded a critical finding against it; the
        backstop refreshed a DIFFERENT instance, moving the row to NOT_RECOMMENDED
        at N+1 and recording that transition; the session then renamed its
        deployment and saved it, writing READY at revision N back over the row.
        The receipt published READY over an open critical finding, and every
        recompute after that computed revision N+1 again, collided with the
        transition already recorded there, and failed -- for good.

        So a save that UPDATEs a stored row writes every loaded column except the
        decision's. There is no race to lose: the columns are not in the UPDATE
        statement, rather than restored from a read taken before it. A save that
        names one in ``update_fields`` is refused (:class:`DecisionColumnWriteRefused`).
        An INSERT keeps them -- a new row has no transition log to fall behind, and
        the backstop refreshes its decision once its transaction commits.

        One consequence, deliberate: a stale instance of a deployment deleted since
        it was loaded is no longer re-inserted by ``save()`` (Django's UPDATE-else-
        INSERT); the update names its columns, so it fails with ``DatabaseError``
        instead of resurrecting a deployment whose findings and transition log were
        deleted with it, holding the decision they supported.

        ``loaddata`` restores rows through ``save_base`` and is untouched: a fixture
        comes back as it was dumped, stored decision included.
        """
        if update_fields is not None:
            update_fields = frozenset(update_fields)
            named = DECISION_OWNED_FIELDS & update_fields
            if named:
                raise DecisionColumnWriteRefused(
                    f"{sorted(named)} are written only by the decision refresh "
                    "(assurance.decision.recompute_decision / "
                    "assurance.revision.accept_transition), never by Deployment.save()"
                )
        elif not force_insert and self.pk is not None and self._saves_over_a_stored_row(using):
            update_fields = [
                field.attname
                for field in self._meta.concrete_fields
                if not field.primary_key
                and not field.generated
                and field.name not in DECISION_OWNED_FIELDS
                # Only what was loaded, as Django's own save does for a deferred
                # instance: a deferred column has nothing to write but the value
                # it would first have to fetch.
                and field.attname in self.__dict__
            ]
        super().save(
            force_insert=force_insert,
            force_update=force_update,
            using=using,
            update_fields=update_fields,
        )

    save.alters_data = True

    def _saves_over_a_stored_row(self, using) -> bool:
        """Whether a plain save of this instance would UPDATE a stored row.

        Every instance loaded from the database would. So would one BUILT with the
        pk of a stored row -- ``Deployment(pk=7, name="x").save()`` -- which Django
        saves as an UPDATE of row 7, every column included, before it falls back to
        an INSERT; for that rare shape one existence query is the price of not
        writing its default decision over row 7's.
        """
        if not self._state.adding:
            return True
        db = using or router.db_for_write(type(self), instance=self)
        return type(self)._base_manager.using(db).filter(pk=self.pk).exists()


# ---------------------------------------------------------------------------
# Asset — a component of a deployment (Assurance Graph node precursor)
# ---------------------------------------------------------------------------


class Asset(models.Model):
    """One component of a deployment: a model, agent, tool, API, gateway, vector
    DB, service account, data store, MCP server, and so on.

    Phase 0 records assets as first-class rows so findings can attach to *what*
    they concern. Phase 1.1 (AI Asset Discovery) populates and classifies them;
    the ``classification`` field is here now so discovery has somewhere to write."""

    class Kind(models.TextChoices):
        MODEL = "model", "Model"
        AGENT = "agent", "Agent"
        TOOL = "tool", "Tool"
        API = "api", "API"
        GATEWAY = "gateway", "AI gateway"
        VECTOR_DB = "vector_db", "Vector database"
        SERVICE_ACCOUNT = "service_account", "Service account"
        DATA_STORE = "data_store", "Data store"
        MCP_SERVER = "mcp_server", "MCP server"
        SKILL = "skill", "Agent skill"
        OTHER = "other", "Other"

    class Classification(models.TextChoices):
        APPROVED = "approved", "Approved"
        KNOWN = "known", "Known"
        UNMANAGED = "unmanaged", "Unmanaged"
        UNKNOWN = "unknown", "Unknown"
        HIGH_RISK = "high_risk", "High risk"
        RETIRED = "retired", "Retired but reachable"

    class ClassificationSource(models.TextChoices):
        # Who set the current classification. A machine-derived classification may
        # be moved by a later re-derive (so a host leaving scope is downgraded to
        # UNMANAGED); a human-set one is authoritative and a re-derive never touches
        # it. This is the provenance that lets discovery correct itself without
        # clobbering an operator's deliberate reclassification.
        MACHINE = "machine", "Machine-derived"
        HUMAN = "human", "Human-set"

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="assets"
    )
    kind = models.CharField(max_length=32, choices=Kind.choices, default=Kind.OTHER)
    # When something actually TESTED this asset, and what did. Observing an asset
    # is not assessing it: discovery finds that an MCP server exists, which says
    # nothing about whether anything probed it. A clean test leaves no finding, so
    # coverage cannot be read off the findings -- absence of a finding is exactly
    # the ambiguity this field removes. Null means "nothing has recorded assessing
    # this", which is never read as "assessed and clean".
    assessed_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="When something last assessed this asset (not merely observed it).",
    )
    assessed_by = models.CharField(
        max_length=128,
        blank=True,
        help_text="What assessed it, as the assessing engine reported itself.",
    )
    name = models.CharField(max_length=255)
    # A stable identifier for the component: an endpoint URL, ARN, tool name, etc.
    identifier = models.CharField(max_length=1024, blank=True)
    provider = models.ForeignKey(
        Provider, on_delete=models.SET_NULL, null=True, blank=True, related_name="assets"
    )
    classification = models.CharField(
        max_length=32, choices=Classification.choices, default=Classification.KNOWN
    )
    classification_source = models.CharField(
        max_length=16,
        choices=ClassificationSource.choices,
        default=ClassificationSource.MACHINE,
    )
    metadata = models.JSONField(default=dict, blank=True)
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["deployment", "kind", "name"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "kind", "identifier"],
                name="uq_asset_deployment_kind_identifier",
            ),
        ]
        indexes = [models.Index(fields=["deployment", "kind"])]

    def __str__(self) -> str:
        return f"{self.name} ({self.get_kind_display()})"


# ---------------------------------------------------------------------------
# Finding — the core assurance record
# ---------------------------------------------------------------------------


class Finding(models.Model):
    """One structured finding: what a scan concluded, reduced to the full schema
    a release decision and a remediation workflow need.

    The raw engine dict is preserved in ``raw`` for provenance, but the columns
    here are what the product queries on: severity, confidence, CVSS, **lifecycle
    status**, **owner**, **impact**, control mapping, and the **retest flag** —
    the fields the old ``engine_response`` JSON did not expose. A finding is
    deduplicated within a deployment by ``fingerprint`` so re-scanning updates a
    finding rather than duplicating it (the basis for change intelligence and
    retest tracking)."""

    class Status(models.TextChoices):
        OPEN = "open", "Open"
        TRIAGED = "triaged", "Triaged"
        REMEDIATING = "remediating", "Remediating"
        RETESTING = "retesting", "Retesting"
        # A control limits a specific path, but the underlying defect is still
        # there. Distinct from REMEDIATING, which says a fix is in progress: a
        # contained finding may have no fix in progress at all, and reporting it as
        # REMEDIATING would claim work nobody is doing. Never resolved.
        CONTAINED = "contained", "Contained (defect not removed)"
        # A premise behind an earlier decision changed or became unreliable, so the
        # finding's severity and evidence can no longer be trusted as they stand.
        # Distinct from OPEN, which says a fresh, undecided case: this one WAS
        # decided, and the ground moved under it.
        INVALIDATED = "invalidated", "Invalidated (premise no longer holds)"
        CLOSED = "closed", "Verified closed"
        ACCEPTED = "accepted", "Accepted risk"
        FALSE_POSITIVE = "false_positive", "False positive"

    # What each status must NOT be read as. Two of these states exist because the
    # existing ones were being stretched to cover them, and a state whose wrong
    # reading is obvious to whoever added it is not obvious to a reader six months
    # later looking at a report. Carried as data so the API and the dashboard show
    # the same caveat rather than each inventing one.
    MUST_NOT_IMPLY = {
        Status.CONTAINED: "The defect has not been removed. A control limits one path to "
        "it; the weakness itself is still present, and no fix is implied.",
        Status.INVALIDATED: "No exploitation is implied, and no fix is implied. The "
        "premise behind the earlier assessment changed, so the finding needs "
        "re-assessing -- it is not a confirmed incident and not a closed case.",
        Status.REMEDIATING: "A fix being in progress is not a fix being done, and not a "
        "risk being contained in the meantime.",
        Status.ACCEPTED: "Accepted is a human decision to carry the risk, not evidence "
        "that the risk is small.",
    }

    class RemediationState(models.TextChoices):
        """Where the *fix* is in the human remediation workflow (Phase 2.3).

        This is a **separate axis** from ``Status`` above. ``Status`` is the
        security disposition — is the risk still live? ``RemediationState`` is
        the ticket-like process of getting a human to fix it. The two must never
        be conflated: a finding is only *securely* resolved via ``Status``
        (CLOSED / ACCEPTED / FALSE_POSITIVE); reaching ``RESOLVED`` here is a
        process claim ("someone says the work is done"), not proof the risk is
        gone. Legal moves between these states are enforced in
        ``assurance.remediation``; illegal jumps are rejected, not coerced."""

        NEW = "new", "New"
        TRIAGED = "triaged", "Triaged"
        IN_PROGRESS = "in_progress", "In progress"
        IN_REVIEW = "in_review", "In review"
        RESOLVED = "resolved", "Resolved"
        WONT_FIX = "wont_fix", "Won't fix"

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)

    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="findings"
    )
    asset = models.ForeignKey(
        Asset, on_delete=models.SET_NULL, null=True, blank=True, related_name="findings"
    )
    # The scan this finding was (last) observed in. SET_NULL so history-trimming a
    # scan never deletes the durable finding.
    scan = models.ForeignKey(
        "pentest.PentestScan",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assurance_findings",
    )

    # Stable dedup key within a deployment: hash of deployment + type + location.
    fingerprint = models.CharField(max_length=64, db_index=True)

    finding_type = models.CharField(max_length=128)
    title = models.CharField(max_length=512)
    severity = models.CharField(max_length=16, choices=SEVERITY_CHOICES, default=SEVERITY_INFO)
    # Nullable with NO default. A 0.5 default is false precision: it is a number
    # nobody computed, indistinguishable in every report and every API response
    # from a real 0.5 that a detector actually measured. The Claims engine already
    # returns None rather than a number for an unknown confidence; this is the
    # older model catching up with the discipline the rest of the platform is built
    # on. Null means "not known", and null is never rendered as a figure.
    confidence = models.FloatField(null=True, blank=True)
    cvss_score = models.FloatField(null=True, blank=True)
    cvss_vector = models.CharField(max_length=128, blank=True)

    status = models.CharField(
        max_length=24, choices=Status.choices, default=Status.OPEN, db_index=True
    )
    # When a person's acceptance of this risk lapses (owner decision Q6). Accepting
    # a risk is a decision to carry it for a stated time, not a closure: while it
    # stands it holds the deployment at READY_RESTRICTED at best, and once it
    # lapses -- or for an acceptance that never named an end -- the decision needs
    # more evidence. Required to accept, cleared by any other status.
    risk_accepted_until = models.DateTimeField(null=True, blank=True)
    # The severity the acceptance was given at. A person who accepted a medium did
    # not accept the critical the next scan reported under the same signature --
    # ingest refreshes the severity and leaves the status alone -- so an acceptance
    # stands only while the finding is no more severe than this. Blank on an
    # acceptance that does not say (one set before this was recorded, or outside
    # the route that records it), which reads as lapsed: an acceptance of an
    # unknown severity is not one anybody can be shown to have made.
    # Defaulted in the database too, so a writer that predates the column -- the
    # release before this one, mid-rollout -- can still insert a finding: blank,
    # which covers nothing, the conservative reading.
    risk_accepted_severity = models.CharField(max_length=16, blank=True, default="", db_default="")
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="owned_findings",
    )

    # --- Remediation workflow (Phase 2.3) — the *human process* of getting this
    # finding fixed, tracked ORTHOGONALLY to ``status`` above. ``status`` is the
    # security disposition (is the risk still live?); ``remediation_state`` is
    # where the fix sits in the human workflow, and ``assignee`` is who is doing
    # that work. ``owner`` stays the person accountable for the disposition (who
    # moves ``status``); ``assignee`` is the distinct person doing the fix — the
    # two axes are kept separate on purpose. Every change here is attributed via
    # ``RemediationEvent`` and gated through ``assurance.remediation``; none of it
    # ever touches ``status`` or the deployment decision.
    assignee = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assigned_findings",
    )
    remediation_state = models.CharField(
        max_length=24,
        choices=RemediationState.choices,
        default=RemediationState.NEW,
        db_index=True,
    )

    # Technical consequence, business consequence, and the fix — the narrative a
    # decision needs and the JSON did not carry as fields.
    impact = models.TextField(blank=True)
    business_impact = models.TextField(blank=True)
    recommendation = models.TextField(blank=True)
    # Control/framework mapping (MITRE technique ids today; NIST/OWASP/etc. as the
    # compliance layer lands). A dict, e.g. {"mitre": ["T1190"], "owasp": [...]}.
    control_mapping = models.JSONField(default=dict, blank=True)
    # Where the finding was observed (endpoint, parameter, component).
    location = models.CharField(max_length=1024, blank=True)

    # A failure must be proven fixed; this drives the retest workflow.
    retest_required = models.BooleanField(default=False)

    # The original engine finding dict, kept for provenance and re-derivation.
    raw = models.JSONField(default=dict, blank=True)

    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_seen"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "fingerprint"], name="uq_finding_deployment_fingerprint"
            ),
        ]
        indexes = [
            models.Index(fields=["deployment", "status"]),
            models.Index(fields=["severity"]),
        ]

    def __str__(self) -> str:
        return f"{self.title} [{self.severity}]"

    def clean(self):
        # The admin's form reads the retest-closure gate before it saves, so a
        # refused close is shown on the form rather than raised from the save.
        from django.core.exceptions import ValidationError

        from .remediation import ContractRequired, enforce_contract
        from .retest_closure import ClosureRefused, enforce

        super().clean()
        try:
            enforce_contract(self)
            enforce(self)
        except (ContractRequired, ClosureRefused) as exc:
            raise ValidationError(exc.reasons) from exc

    def save(self, *args, **kwargs):
        # No fix before agreement: a move of the remediation into a working state
        # needs a current repair contract (assurance.remediation.enforce_contract).
        # FREEZE.md: closure is effect-backed only. Every write of a retest-required
        # finding to CLOSED, or its remediation to RESOLVED, passes the one gate in
        # assurance.retest_closure; a refusal leaves the row as it was.
        from .remediation import enforce_contract
        from .retest_closure import enforce

        enforce_contract(self, kwargs.get("update_fields"))
        enforce(self, kwargs.get("update_fields"))
        # Who moved the status, from what and when, in the same transaction as the move
        # (assurance.finding_history). A save that leaves the status alone is as it was.
        from . import finding_history

        moved_from = finding_history.moving(self, kwargs.get("update_fields"))
        if moved_from is None:
            super().save(*args, **kwargs)
            return
        with transaction.atomic():
            super().save(*args, **kwargs)
            finding_history.note(self, moved_from)

    @property
    def evidence_class(self) -> str:
        """The finding's honest evidence class: the *weakest* class among its
        evidence rows (a chain is only as strong as its weakest link). Falls back
        to UNKNOWN when nothing is attached yet."""
        classes = [e.classification for e in self.evidence.all()]
        if not classes:
            return EvidenceClass.UNKNOWN.value
        return max(classes, key=evidence_strength)

    @property
    def standing_evidence_class(self) -> str:
        """The class the finding stands on when the question is whether anybody has
        observed it: its weakest row, as :attr:`evidence_class`, but leaving out what was
        only STATED of it (document-supported, contractually stated, vendor-asserted)
        where another row is an observation (configuration-verified or stronger).

        The two kinds of weak row differ in what they say. A statement says that the
        finding is so: beside an observation it adds to what is known and takes nothing
        from it, so a contract filed on a finding somebody saw does not make it less
        known. A row that is partially verified, unknown or not documented says that
        something was looked at and not settled, and an observation beside it does not
        say that it was: it stays the weakest link. Told apart by the evidence order, so
        a class added to it, or a label nobody defined, falls on one side or the other."""
        classes = [e.classification for e in self.evidence.all()] or [EvidenceClass.UNKNOWN.value]
        observed = evidence_strength(EvidenceClass.CONFIGURATION_VERIFIED)
        unsettled = evidence_strength(EvidenceClass.PARTIALLY_VERIFIED)
        if any(evidence_strength(c) <= observed for c in classes):
            classes = [c for c in classes if not observed < evidence_strength(c) < unsettled]
        return max(classes, key=evidence_strength)


# ---------------------------------------------------------------------------
# Evidence — graded proof behind a finding
# ---------------------------------------------------------------------------


# A finding a human has dispositioned is no longer the machine's to move: the
# derivers that create, refresh and auto-resolve machine-owned rows all stop at
# this boundary. Defined once here, beside the statuses themselves, because three
# modules asked the same question and two of them had their own copy of the
# answer — which is how the derivers drift apart without anyone noticing.
RESOLVED_FINDING_STATUSES = frozenset(
    {Finding.Status.CLOSED, Finding.Status.ACCEPTED, Finding.Status.FALSE_POSITIVE}
)

# Statuses whose severity can no longer be trusted as it stands: the finding is
# neither resolved nor a live weakness at a known severity. An INVALIDATED finding
# drives "needs more evidence", because its premise moved -- reporting its old
# severity would be reporting a number the evidence no longer supports, and
# dropping it would be reporting a clean bill nobody established.
#
# CONTAINED is deliberately NOT here: a contained finding's severity is still
# exactly what it was. What changed is that one path to it is limited, which is not
# the same as the defect being smaller.
UNTRUSTED_SEVERITY_STATUSES = frozenset({Finding.Status.INVALIDATED})


class Evidence(models.Model):
    """A piece of proof behind a finding, graded by how strongly it is known.

    This is where the evidence-classification taxonomy (roadmap 0.3) lives as
    data rather than a display string. A finding observed by an active scan that
    reached the target is ``technically_verified``; one read from configuration is
    ``configuration_verified``; a provider claim is ``vendor_asserted``; and so
    on. ``content_hash`` gives each record simple provenance without storing
    anything sensitive verbatim."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="evidence")
    classification = models.CharField(max_length=32, choices=EvidenceClass.choices)
    summary = models.TextField(blank=True)
    # Where this evidence came from: "engine_scan", "configuration", "contract",
    # "vendor_doc", etc.
    source = models.CharField(max_length=120, blank=True)
    # Content hash for provenance (never the raw secret material).
    content_hash = models.CharField(max_length=64, blank=True)
    raw = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]
        indexes = [models.Index(fields=["finding", "classification"])]

    def __str__(self) -> str:
        return f"{self.get_classification_display()} for finding {self.finding_id}"


# ---------------------------------------------------------------------------
# RemediationEvent — one attributed step in a finding's remediation workflow
# ---------------------------------------------------------------------------


class RemediationEvent(models.Model):
    """One attributed step in a finding's remediation workflow (Phase 2.3).

    Every assignment and every workflow-state change on a finding writes one of
    these, so the human remediation *process* is a durable, attributed audit
    trail — who moved it, from where to where, and why. It reuses the actor +
    note + ordered-timestamp attribution pattern the failsafe control plane
    already established (:class:`failsafe.models.FailsafeAuditEvent`) rather than
    inventing a second attribution mechanism.

    This log is about the process, never the security disposition: a ``to_state``
    of RESOLVED records that a human called the remediation work done, not that
    the finding is securely closed (that remains ``Finding.status``). An event
    where ``from_state == to_state`` marks an assignment or a note that did not
    move the workflow. ``from_state`` is blank only for a synthetic seed event."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    finding = models.ForeignKey(
        Finding, on_delete=models.CASCADE, related_name="remediation_events"
    )
    from_state = models.CharField(
        max_length=24, choices=Finding.RemediationState.choices, blank=True
    )
    to_state = models.CharField(max_length=24, choices=Finding.RemediationState.choices)
    # Who made the change. SET_NULL so removing a user never deletes the trail; a
    # null actor reads as "no longer attributable", never as "no one did it".
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="remediation_events",
    )
    note = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]
        indexes = [models.Index(fields=["finding", "created_at"])]

    def __str__(self) -> str:
        return f"{self.from_state or '∅'} → {self.to_state} on finding {self.finding_id}"


class FindingStatusChangeRewriteRefused(ValueError):
    """A recorded change of a finding's status was asked to change or go away."""


class FindingStatusChangeQuerySet(HistoryQuerySet):
    refused = FindingStatusChangeRewriteRefused
    rewritten = "A recorded change of a finding's status is history and is never rewritten."
    deleted = "A recorded change of a finding's status is history and is never deleted."


class FindingStatusChange(models.Model):
    """One move of :attr:`Finding.status`: from what, to what, when, and who or which machine
    rule made it (:mod:`assurance.finding_history`, its only writer).

    ``changed_by_ref`` is ``user:<id>``, text and never a key to the account, so it outlives
    the account and removing one runs nothing here. Both it and ``rule`` are "" where the
    save did not say whose it was. Append-only: it goes only with its finding."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    finding = HistoryForeignKey(Finding, on_delete=models.CASCADE, related_name="status_changes")
    #: "" for a finding that was made in ``to_status``.
    from_status = models.CharField(max_length=24, choices=Finding.Status.choices, blank=True)
    to_status = models.CharField(max_length=24, choices=Finding.Status.choices)
    changed_by_ref = models.CharField(max_length=40, blank=True, default="")
    rule = models.CharField(max_length=64, blank=True, default="")
    changed_at = models.DateTimeField(default=timezone.now)

    objects = FindingStatusChangeQuerySet.as_manager()

    class Meta:
        ordering = ["finding_id", "id"]
        indexes = [models.Index(fields=["finding", "changed_at"], name="finding_status_change_at")]

    def save(self, *args, **kwargs):
        refusal = FindingStatusChangeRewriteRefused(FindingStatusChangeQuerySet.rewritten)
        super().save(*args, **insert_only(self, kwargs, refusal))

    def delete(self, *args, **kwargs):
        raise FindingStatusChangeRewriteRefused(FindingStatusChangeQuerySet.deleted)

    def __str__(self) -> str:
        return f"{self.from_status or 'made'} to {self.to_status} on finding {self.finding_id}"


# ---------------------------------------------------------------------------
# Unknown — a named gap in what we can verify (the Unknowns Register)
# ---------------------------------------------------------------------------


class Unknown(models.Model):
    """A thing we could not verify, tracked as a first-class managed object.

    Roadmap Phase 0.4. The discipline that keeps Mythos honest is refusing to
    turn "we couldn't confirm this" into either a clean bill or a finding. An
    Unknown is the third state: a specific question about a deployment that the
    evidence does not answer yet — *why it matters*, *what evidence would close
    it*, and *how much it moves the deployment decision*. It carries an owner and
    a review date so a gap is worked, not forgotten.

    Unknowns are derived idempotently from two sources (see
    ``assurance.unknowns``) — findings whose honest evidence class is no observation,
    and provider postures the data-boundary assessment could not assess because
    nobody declared them — and can also be raised by hand. The second source
    matters because a gap with no finding behind it is exactly the one a
    findings-only register reports as zero.
    Like a finding, an Unknown is keyed within its deployment by a fingerprint so
    a re-derive updates the row rather than duplicating it, and human-set state
    (status, owner, review date, notes) survives a re-derive."""

    class Status(models.TextChoices):
        OPEN = "open", "Open"
        INVESTIGATING = "investigating", "Investigating"
        RESOLVED = "resolved", "Resolved"
        ACCEPTED = "accepted", "Accepted as residual risk"

    class Impact(models.TextChoices):
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"

    class Source(models.TextChoices):
        DERIVED = "derived", "Derived from a finding"
        POSTURE = "posture", "Derived from an undeclared provider posture"
        # Raised by the chain birth registry. Machine-raised, but deliberately
        # NOT in ``unknowns._MACHINE_SOURCES``: that sweep auto-resolves any gap
        # whose condition has closed, and a re-born chain is an EVENT rather than
        # a condition. A chain that was born twice was born twice permanently;
        # nothing the engine does later un-does it, so the gap closes only when a
        # person accounts for what happened. Left in the sweep, the next ingest
        # would quietly resolve the one alert this whole mechanism exists to
        # raise.
        CHAIN = "chain", "Raised by the chain birth registry"
        MANUAL = "manual", "Raised manually"

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)

    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="unknowns"
    )
    # The finding this gap was derived from, when it was. SET_NULL so resolving or
    # trimming the finding never deletes a gap a human is still working.
    finding = models.ForeignKey(
        Finding,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="unknowns",
    )

    # What this gap is *about*, as a slug: ``prompt-injection`` for an unconfirmed
    # prompt-injection finding, ``training-posture`` for an undeclared provider
    # posture. A label, not a key — the fingerprint is the dedup key, and two gaps
    # of the same kind legitimately share a subject. It exists so a consumer
    # outside this database (a report, an export, a benchmark answer key) can name
    # a kind of gap without carrying a hash or an auto-increment id around.
    subject = models.CharField(max_length=200, blank=True, db_index=True)

    # Stable dedup key within a deployment (hash of the namespaced subject).
    fingerprint = models.CharField(max_length=64, db_index=True)

    # The three questions an Unknown must answer to be worth tracking.
    question = models.TextField()
    why_it_matters = models.TextField(blank=True)
    evidence_needed = models.TextField(blank=True)

    # The grade shown: the machine's, until a person sets one, and then theirs.
    deployment_impact = models.CharField(
        max_length=16, choices=Impact.choices, default=Impact.MEDIUM
    )
    # Whether a person set the grade above. A re-derive writes it only where this is
    # not True. Null is "not recorded": the row is from before this was kept, or nothing
    # said when it was made.
    impact_set_by_person = models.BooleanField(null=True, blank=True, default=None)
    # The machine's own grade, refreshed by every derive whoever set the one shown. Null
    # where no machine has graded the gap since this was kept, as with one raised by hand.
    machine_impact = models.CharField(
        max_length=16, choices=Impact.choices, null=True, blank=True, default=None
    )
    status = models.CharField(
        max_length=24, choices=Status.choices, default=Status.OPEN, db_index=True
    )
    source = models.CharField(
        max_length=16, choices=Source.choices, default=Source.DERIVED
    )
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="owned_unknowns",
    )
    # A human note that a re-derive must never clobber.
    notes = models.TextField(blank=True)
    # When this gap should be revisited if still open.
    review_by = models.DateField(null=True, blank=True)
    # True when the deriver (not a human) set this to RESOLVED because the gap
    # closed. Lets a re-derive re-open a machine-resolved gap that has come back,
    # while never touching one a human resolved or accepted.
    auto_resolved = models.BooleanField(default=False)

    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "fingerprint"], name="uq_unknown_deployment_fingerprint"
            ),
        ]
        indexes = [
            models.Index(fields=["deployment", "status"]),
            models.Index(fields=["deployment_impact"]),
        ]

    def __str__(self) -> str:
        return f"{self.question[:60]} [{self.get_status_display()}]"

    @property
    def is_open(self) -> bool:
        return self.status in (self.Status.OPEN, self.Status.INVESTIGATING)


# ---------------------------------------------------------------------------
# DataBoundary — the approved data-flow boundary for a deployment (Phase 1.4)
# ---------------------------------------------------------------------------


class DataBoundary(models.Model):
    """The data boundary a customer *approves* for a deployment — the other half
    of the AI Data Boundary Assessment (Phase 1.4).

    Assurance discovery already knows the deployment's **actual** data
    destinations: the providers and components it depends on (assets → providers,
    Phase 1.1/1.2/1.6) and each one's declared posture (region, retention,
    training, subprocessors — the Provider Assurance Profile, Phase 1.5). What was
    missing is the **approved** side: what the customer says the system *may* do
    with data. This row holds that declaration, so ``assurance.boundary`` can
    reconcile approved-vs-actual and surface where they disagree.

    Defaults are the safe ones: training on customer data and third-party sharing
    are **not** approved unless a human says so, so an undeclared boundary never
    reads as permission. An empty ``allowed_regions`` means no region restriction
    has been declared (any region is in-boundary), which the assessment reports as
    *not assessed* rather than *approved*."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    deployment = models.OneToOneField(
        Deployment, on_delete=models.CASCADE, related_name="data_boundary"
    )
    # The regions data is approved to be processed in (e.g. ["eu-west-1", "eu"]).
    # Empty = no region restriction declared (not the same as "all approved").
    allowed_regions = models.JSONField(default=list, blank=True)
    # Whether the system is approved to have its data trained on, or shared with
    # third parties / subprocessors. Off by default: silence is not consent.
    training_allowed = models.BooleanField(default=False)
    third_party_sharing_allowed = models.BooleanField(default=False)
    notes = models.TextField(blank=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="data_boundaries",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"Data boundary for {self.deployment.name}"


# ---------------------------------------------------------------------------
# AssuranceClaim — a version-bound, falsifiable assurance statement (SPINE)
# ---------------------------------------------------------------------------


class LegalObligation(models.Model):
    """A legal or regulatory obligation a deployment is subject to (Phase 2 item 6).

    Kept as a record of its own, deliberately separate from technical claims. The
    two drift for different reasons and on different clocks: a system changes when
    someone edits it, a rule changes when a legislature or regulator moves, and
    folding the second into the system fingerprint would make a statute's
    commencement look like a configuration edit.

    ``authority_tier`` is not decoration. An advisory note and a statute both
    "changed", and treating them as the same event is how a review queue fills
    with noise until nobody reads it. The tier travels so a reviewer can triage
    before opening anything.

    ``operative_date`` is when the rule BITES, which is not when it was published
    and not when we recorded it. A claim assessed before a rule was published and
    a claim assessed after publication but before commencement are in different
    positions, and only the operative date tells them apart.
    """

    class AuthorityTier(models.TextChoices):
        # Ordered strongest to weakest. A reviewer triaging a queue needs to know
        # whether they are looking at binding law or somebody's view of it.
        STATUTE = "statute", "Statute"
        REGULATION = "regulation", "Regulation"
        BINDING_GUIDANCE = "binding_guidance", "Binding guidance"
        CASE_LAW = "case_law", "Case law"
        ADVISORY = "advisory", "Advisory guidance"

    class ReviewStatus(models.TextChoices):
        # The registry's own review state -- whether a lawyer has read THIS
        # record. Distinct from whether any claim has been judged against it.
        UNREVIEWED = "unreviewed", "Not reviewed"
        UNDER_REVIEW = "under_review", "Under review"
        REVIEWED = "reviewed", "Reviewed"

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)

    jurisdiction = models.CharField(max_length=64, db_index=True)
    authority_tier = models.CharField(max_length=32, choices=AuthorityTier.choices)
    source = models.CharField(max_length=255)
    # The version of the source instrument. A rule that is amended is a new
    # version of the same obligation, not a new obligation -- which is what makes
    # "this claim was assessed under v2 and we are now on v3" expressible.
    source_version = models.CharField(max_length=64)
    # When the rule takes effect. NOT when it was published and not when it was
    # recorded here; see the class docstring.
    operative_date = models.DateField()
    # Quantitative triggers and carve-outs, as recorded. Free-form because the
    # shape differs per instrument and inventing a schema would force every
    # obligation into whichever one we happened to see first.
    thresholds = models.JSONField(default=dict, blank=True)
    exemptions = models.JSONField(default=list, blank=True)

    legal_review_status = models.CharField(
        max_length=32, choices=ReviewStatus.choices, default=ReviewStatus.UNREVIEWED
    )

    # The deployments this obligation binds. EXPLICIT, never inferred from a
    # region code or a boundary policy: guessing that an EU data boundary implies
    # a given regulation is a legal judgment, and this layer does not make those.
    deployments = models.ManyToManyField(
        "Deployment", related_name="legal_obligations", blank=True
    )

    superseded_by = models.ForeignKey(
        "self", on_delete=models.SET_NULL, null=True, blank=True, related_name="supersedes"
    )
    # Why it was replaced (:mod:`assurance.replaced_why`); both empty: no reason was kept.
    replaced_reason = models.CharField(max_length=32, blank=True, default="", editable=False)
    replaced_why = models.TextField(blank=True, default="", editable=False)

    # Who recorded this version (the legal-obligations route, :mod:`assurance.legal_api`).
    # SET_NULL with the name kept beside it, as an economics author is: removing an
    # operator is a stop and is never held back by a record they made, and the version
    # still says who recorded it. Both empty on a version recorded before this field
    # existed, or by code with nobody behind it -- read as "not recorded", never as a
    # person.
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="legal_obligations_recorded",
    )
    recorded_by_username = models.CharField(max_length=150, blank=True, default="", editable=False)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["jurisdiction", "source", "-operative_date"]
        constraints = [
            models.UniqueConstraint(
                fields=["jurisdiction", "source", "source_version"],
                name="uq_legal_obligation_version",
            ),
        ]
        indexes = [models.Index(fields=["jurisdiction", "operative_date"])]

    def __str__(self) -> str:
        return f"{self.jurisdiction} {self.source} v{self.source_version}"


class LegalReviewOwed(models.Model):
    """One deployment owed the review flag an obligation's move calls for, not yet
    written (:func:`assurance.legal.owe_reviews`).

    A supersession records the move and one of these per bound deployment in its own
    short transaction, and the flags are written after it commits, one deployment per
    transaction (:func:`assurance.legal.settle_reviews_owed`): the write lock a stop
    waits on is never held for every bound deployment's claims and decision at once
    (the SAFETY RULE; the lead's decision of 19 Oct). Settling a row flags that
    deployment's claims, refreshes its decision and deletes the row in one
    transaction, so a row still here is a review not flagged yet -- what a process
    that died midway left, for ``manage.py settle_legal_reviews``. The decision does
    not read it: the claims and the decision move together when it settles.
    """

    id = models.BigAutoField(primary_key=True)
    obligation = models.ForeignKey(LegalObligation, on_delete=models.CASCADE, related_name="reviews_owed")
    deployment = models.ForeignKey("Deployment", on_delete=models.CASCADE, related_name="legal_reviews_owed")
    # The note the flag writes on each claim event: what moved and who recorded it.
    note = models.TextField(blank=True)
    owed_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["pk"]
        constraints = [
            models.UniqueConstraint(fields=["obligation", "deployment"], name="uq_legal_review_owed"),
        ]

    def __str__(self) -> str:
        return f"review owed: {self.obligation_id} on deployment {self.deployment_id}"


class MaterialityDecision(models.Model):
    """A human's recorded judgment that an obligation does, or does not, make a
    claim legally stale.

    The gate. Nothing else may move a claim's legal status to STALE or back to
    CURRENT, because the judgment "this change matters legally" is not one a hash
    comparison can make. The roadmap is explicit that inferring it either way is
    dishonest: treating every config edit as automatically material floods the
    queue, and treating none as material means the axis never fires.

    ``decided_by`` and ``rationale`` are both required. A decision with no person
    behind it is not a human decision, and one with no reasoning cannot be
    reviewed later by the person who has to defend it.
    """

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)

    claim = models.ForeignKey(
        "AssuranceClaim", on_delete=models.CASCADE, related_name="materiality_decisions"
    )
    obligation = models.ForeignKey(
        LegalObligation, on_delete=models.CASCADE, related_name="materiality_decisions"
    )
    # PROTECT, not SET_NULL: a decision whose decider has been deleted is an
    # unattributed legal judgment, and the record must not be able to become one.
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="materiality_decisions"
    )
    # True: this obligation makes the claim legally stale. False: it does not.
    # There is no third value here -- the "nobody has judged yet" state lives on
    # the claim as REVIEW_PENDING, because it is the absence of a decision rather
    # than a kind of decision.
    material = models.BooleanField()
    rationale = models.TextField()
    decided_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-decided_at"]
        indexes = [models.Index(fields=["claim", "obligation"])]

    def __str__(self) -> str:
        verdict = "material" if self.material else "not material"
        return f"{self.claim_id} x {self.obligation_id}: {verdict}"


class DecisionTransition(models.Model):
    """One accepted change of a deployment's decision — the outbox row.

    Written in the same transaction as the decision it records (see
    :func:`assurance.revision.accept_transition`), so the pair cannot come apart:
    a decision whose transition is missing, or a transition whose decision never
    landed, cannot both exist and be observed.

    It is also the only durable answer to "how did we get here". The deployment
    carries one decision; a deployment that went READY → NOT_RECOMMENDED → READY
    looks identical to one that was always READY, and the difference is the whole
    story. ``basis_digest`` carries what the decision was computed from, so two
    agreeing decisions can still be told apart by the evidence behind them.
    """

    id = models.BigAutoField(primary_key=True)
    deployment = models.ForeignKey(
        "Deployment", on_delete=models.CASCADE, related_name="decision_transitions"
    )
    # Monotonic per deployment, matching `Deployment.decision_revision` after this
    # transition committed. Unique per deployment, which is what makes a duplicate
    # or a skipped revision a database error rather than a silent inconsistency.
    revision = models.PositiveBigIntegerField()
    # Empty string, not null, for "there was no decision before this" — an
    # unassessed deployment has no decision, and that is a real starting state
    # rather than missing data.
    from_decision = models.CharField(max_length=32, blank=True)
    to_decision = models.CharField(max_length=32, blank=True)
    # What the decision was computed from (a receipt digest, a claim-state
    # digest). Blank when the caller did not supply one — recorded as absent
    # rather than as a digest of nothing.
    basis_digest = models.CharField(max_length=64, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    # When a downstream consumer confirmed it had processed this transition. Null
    # means not yet, which is never read as "delivered and uneventful".
    delivered_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["deployment_id", "revision"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "revision"], name="uq_decision_transition_revision"
            ),
        ]
        indexes = [models.Index(fields=["deployment", "revision"])]

    def __str__(self) -> str:
        return (
            f"{self.deployment_id} r{self.revision}: "
            f"{self.from_decision or '∅'} -> {self.to_decision or '∅'}"
        )


class LegalStatus(models.TextChoices):
    """A claim's standing against the law it was assessed under.

    Four values, and the third is the one that carries the design. NOT_ASSESSED
    is not CURRENT: a claim nobody has ever reviewed legally is not legally sound,
    it is unexamined, and reading the two as the same is how an unreviewed
    deployment ships looking compliant. REVIEW_PENDING is not STALE: an obligation
    moved and a human has not yet judged whether it matters here, which is a fact
    about our queue rather than about the claim.

    Only :func:`assurance.legal.record_materiality_decision` may set CURRENT or
    STALE, because both are legal judgments.

    Every value is prefixed so that no legal value is ever also a valid
    ``ClaimStatus`` value. Both enums want to say "stale", and a bare ``"stale"``
    on both would make ``filter(status=LegalStatus.STALE)`` return the
    technically-stale claims without error — the wrong rows, quietly. Disjoint
    values turn that cross-wiring into a validation error on write and an empty,
    obviously-wrong result on read.
    """

    # Nobody has assessed this claim against any obligation. The honest default,
    # and deliberately not CURRENT.
    NOT_ASSESSED = "legally_not_assessed", "Not legally assessed"
    # A human judged the bound obligations non-material for this claim.
    CURRENT = "legally_current", "Legally current"
    # An obligation moved; no human has judged whether it matters here yet.
    REVIEW_PENDING = "legal_review_pending", "Materiality review pending"
    # A human judged an obligation material: the claim needs re-assessing on
    # legal grounds, whatever the system is doing.
    STALE = "legally_stale", "Legally stale"


class ClaimVerdict(models.TextChoices):
    """The Claim-area answer of the SPINE record (issue #333): what the evidence
    establishes about a claim, as distinct from the claim's lifecycle ``status``.

    Every value is disjoint from every :class:`AssuranceClaim.ClaimStatus` value,
    for the reason :class:`LegalStatus` gives: a verdict written into the status
    column, or filtered against it, is then an error or an empty result rather
    than the wrong rows, quietly.

    INSUFFICIENT_EVIDENCE is first-class and terminal. It is not FAIL (nothing was
    shown false), not INCOMPLETE (nothing that bears on the claim was refused or is
    partial), and never coerced to either: a bounded "we cannot say" is the honest
    answer when nothing that could carry weight was recorded.
    """

    PASS = "pass", "Pass"
    FAIL = "fail", "Fail"
    # Evidence bearing on the claim was recorded and could not be used -- stale,
    # target-authored, unchecked -- or says itself that it is partial. The claim
    # cannot pass on it.
    INCOMPLETE = "incomplete", "Incomplete"
    # Load-bearing evidence on both sides. Never resolved to the favourable
    # reading: the contradiction is recorded and the claim is held.
    CONTESTED = "contested", "Contested"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence", "Insufficient evidence"


class AssuranceClaimQuerySet(models.QuerySet):
    """Where "current" is defined, once.

    Eight call sites used to spell ``valid_to__isnull=True`` by hand to mean
    current. That was correct while the model had one temporal axis and becomes a
    silent defect with two: a retroactive claim is still *believed* (``valid_to``
    null) while describing a window that has closed, so a hand-rolled filter would
    return it as the deployment's live claim and a decision would be computed from
    a fact about last week.

    So the definition lives here and the call sites ask for it. A test greps
    ``assurance/`` for hand-rolled currency filters, because the failure mode of
    one site being missed is invisible: the query still runs and still returns
    rows.
    """

    def current(self):
        """The live version of each claim identity: believed now AND effective now."""
        return self.filter(valid_to__isnull=True, effective_to__isnull=True)

    def believed_now(self):
        """Everything Mythos currently holds, retroactive claims included.

        Distinct from :meth:`current` and rarely what a decision wants. It is what
        an auditor asking "what does Mythos believe today, about any period" needs,
        and naming it separately is what stops that question being answered with
        the current-claims query or the other way round.
        """
        return self.filter(valid_to__isnull=True)

    def closed(self):
        """Every version no longer believed: one a re-derive superseded. What a
        release that did not carry a claim's watches and legal ruling left them on
        (``assurance.carry``) -- history, never a current reading."""
        return self.filter(valid_to__isnull=False)

    def effective_at(self, when):
        """Every version whose EFFECTIVE window contains ``when`` -- what was true
        of the world at that moment, whenever we happened to learn it."""
        return self.filter(effective_from__lte=when).filter(
            Q(effective_to__isnull=True) | Q(effective_to__gt=when)
        )


class AssuranceClaim(models.Model):
    """A positive, falsifiable *statement* an auditor can carry, re-verify, and
    watch expire — the SPINE Phase 1 gap the record did not fill.

    A :class:`Finding` is a negative observation. An **AssuranceClaim** is the
    other side: a positive claim ("this deployment's data destinations are all
    within the approved EU boundary", "the agent's effective access is
    least-privilege") bound to a specific system state (``system_fingerprint``),
    the rule-set version it was evaluated under (``policy_version``), and an
    ``environment``. It is honest by construction, and enforces the invariants the
    rest of the assurance layer lives by:

    1. **Version-bound.** A claim is true *of a system state*. A change in
       ``system_fingerprint`` does not mutate the claim in place — it SUPERSEDES
       the old version (``valid_to`` set, status ``SUPERSEDED``) and opens a new
       current one, so history is append-only and never rewritten.
    1b. **Bitemporal.** Two independent axes, because "when this was true" and
       "when Mythos learned it" are different facts and a single axis silently
       conflates them. ``valid_from``/``valid_to`` are the **recorded** axis: the
       window during which this version was Mythos's current belief.
       ``effective_from``/``effective_to`` are the **effective** axis: the window
       during which the state it describes actually held. A claim is CURRENT only
       when it is both currently believed and currently effective, so a
       late-arriving observation about a window that has already closed is
       recorded as history rather than overwriting today's claim. See
       :meth:`AssuranceClaimQuerySet.current`.
    2. **Never a fabricated pass.** ``confidence`` is ``None`` when the claim is
       UNKNOWN — never ``0.0`` read as a passing score.
    3. **Unknown/contradicted/stale never coerced to verified.** The lifecycle
       (see :mod:`assurance.claims`) refuses any transition into VERIFIED that is
       not backed by verified evidence, and staleness moves a claim *away* from a
       pass, never toward one.
    4. **Vendor claims cannot read VERIFIED.** ``vendor_asserted`` is true when the
       strongest supporting evidence is still vendor-asserted-or-weaker; such a
       claim caps at SUPPORTED, and a human cannot hand-verify it.
    5. **A claim is only as strong as its weakest evidence.** ``evidence_class`` is
       the weakest supporting class behind the claim (the same weakest-link
       discipline :attr:`Finding.evidence_class` uses).
    6. **Attributed lifecycle.** Every status change is a :class:`ClaimEvent` with
       an actor, so who moved a claim, from where to where, is durable and never
       silently coerced.
    """

    class ClaimType(models.TextChoices):
        DATA_BOUNDARY = "data_boundary", "Data boundary"
        EFFECTIVE_ACCESS = "effective_access", "Effective access"
        AI_BOM = "ai_bom", "AI bill of materials"

    class ClaimStatus(models.TextChoices):
        DRAFT = "draft", "Draft"
        SUPPORTED = "supported", "Supported"
        VERIFIED = "verified", "Verified"
        PARTIALLY_VERIFIED = "partially_verified", "Partially verified"
        CONTRADICTED = "contradicted", "Contradicted"
        UNKNOWN = "unknown", "Unknown"
        STALE = "stale", "Stale"
        SUPERSEDED = "superseded", "Superseded"
        REVOKED = "revoked", "Revoked"

    objects = AssuranceClaimQuerySet.as_manager()

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)

    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="assurance_claims"
    )
    # The optional subject of the claim: a specific component it is about. SET_NULL
    # so retiring an asset never deletes the durable claim history.
    asset = models.ForeignKey(
        Asset,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assurance_claims",
    )

    claim_type = models.CharField(max_length=32, choices=ClaimType.choices)
    statement = models.TextField()

    # The STABLE claim-identity key: sha256(deployment.uuid | claim_type |
    # subject_key). The same across every version of the same claim, so a
    # re-derive finds the current version rather than duplicating it.
    fingerprint = models.CharField(max_length=64, db_index=True)
    # The whole-deployment system state when this version was bound, kept as the
    # record of it. It versions a claim on its own only for a row with no
    # `input_fingerprint` (bound before per-claim fingerprints); otherwise the
    # claim's own inputs decide. Never a dedup key on its own.
    system_fingerprint = models.CharField(max_length=64)
    # The inputs THIS claim type rests on (assurance.fingerprint.CLAIM_INPUTS),
    # fingerprinted on their own. A change HERE versions and invalidates the claim;
    # a change to the system fingerprint alone, in an input this claim does not
    # read, does not. Blank on a row bound before per-claim fingerprints existed:
    # such a row is compared by its system fingerprint, the conservative reading,
    # until a re-derive binds it.
    input_fingerprint = models.CharField(max_length=64, blank=True, default="")
    # The rule-set / evaluator version the claim was assessed under (= the receipt
    # standard version), so a consumer knows which policy produced this result.
    policy_version = models.CharField(max_length=120)
    # The environment, copied from the deployment at derivation so a claim carries
    # the context it was made in even if the deployment is later re-homed.
    environment = models.CharField(max_length=32, choices=Deployment.Environment.choices)

    status = models.CharField(
        max_length=32, choices=ClaimStatus.choices, default=ClaimStatus.DRAFT, db_index=True
    )
    # The SECOND, independent invalidation axis (Phase 2 item 6). `status` above
    # tracks system-state drift; this tracks legal drift, and the two must be able
    # to disagree in both directions: a claim can be technically STALE while the
    # law it was assessed under is unchanged, and technically current while the
    # rule beneath it has moved. Folding legal staleness into `status` would make
    # each of those four combinations collapse into two.
    legal_status = models.CharField(
        max_length=32,
        choices=LegalStatus.choices,
        default=LegalStatus.NOT_ASSESSED,
        db_index=True,
    )
    # The WEAKEST supporting evidence class (invariant 5). Defaults to UNKNOWN so a
    # claim with no assessed basis never reads as strongly evidenced.
    evidence_class = models.CharField(
        max_length=32, choices=EvidenceClass.choices, default=EvidenceClass.UNKNOWN
    )
    # None when unknown — NEVER 0.0 read as a passing score (invariant 2).
    confidence = models.FloatField(null=True, blank=True)
    # True when the strongest supporting evidence is still vendor-asserted-or-weaker
    # — such a claim may not read VERIFIED (invariant 4).
    vendor_asserted = models.BooleanField(default=False)

    # The standing six-state decision echo, None-safe: an unassessed deployment has
    # no decision, and an absent decision is never read as "ready".
    assessment = models.CharField(
        max_length=32, choices=Deployment.Decision.choices, null=True, blank=True
    )

    # Honest, non-sensitive narrative — NEVER raw payloads, secrets, or target
    # material. What supports the claim, and what contradicts it.
    supporting_summary = models.TextField(blank=True)
    contradicting_summary = models.TextField(blank=True)
    # The conditions that would falsify this claim (what to watch for), as a list
    # of short strings. A falsifiable claim names how it could be proven wrong.
    invalidation_conditions = models.JSONField(default=list, blank=True)

    # The version that replaced this one, once superseded. SET_NULL so trimming a
    # newer version never deletes the older row's identity.
    superseded_by = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="supersedes",
    )
    # Why it was replaced (:mod:`assurance.replaced_why`); both empty: no reason was kept.
    replaced_reason = models.CharField(max_length=32, blank=True, default="", editable=False)
    replaced_why = models.TextField(blank=True, default="", editable=False)
    # The human accountable for this claim. A re-derive never clobbers it.
    human_owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="owned_claims",
    )
    # The deployment assurance-receipt digest at the time the claim was (last)
    # derived — provenance binding the claim to the evidence state behind it.
    receipt_digest = models.CharField(max_length=64, blank=True)

    # The RECORDED axis: the window during which this version was Mythos's
    # current belief. `valid_to` null means Mythos still believes it. It is set at
    # derivation and closed at supersession, so it tracks knowledge, not the world
    # -- which is why the pair below exists rather than these two being read as
    # both. (They were commented "Bitemporal validity" while being a single axis;
    # that is the conflation this pair removes.)
    valid_from = models.DateTimeField(default=timezone.now)
    valid_to = models.DateTimeField(null=True, blank=True)

    # The EFFECTIVE axis: the window during which the state this claim describes
    # actually held. Defaults to "began when we recorded it, still holding", which
    # is the honest reading for an ordinary derive: we observed it now and have no
    # evidence about earlier. A retroactive observation -- something learned today
    # about a window that closed yesterday -- sets `effective_to`, which is exactly
    # what keeps it out of the current slot.
    effective_from = models.DateTimeField(default=timezone.now)
    effective_to = models.DateTimeField(null=True, blank=True)

    verified_at = models.DateTimeField(null=True, blank=True)
    expiration = models.DateTimeField(null=True, blank=True)

    # The evidence audit's answer (issue #333, :mod:`assurance.evidence_audit`):
    # what the claim's reading and the evidence recorded against it establish
    # together, in the Claim-area vocabulary -- pass / fail / incomplete / contested
    # / insufficient_evidence. Blank only on a row no audit has read: "not audited",
    # which is never read as any of the five. INSUFFICIENT_EVIDENCE is a terminal
    # answer in its own right and is stored as itself, never folded into fail or
    # into the status column's "unknown".
    evidence_verdict = models.CharField(
        max_length=32, choices=ClaimVerdict.choices, blank=True, default=""
    )
    # How that answer was reached: which evidence carried weight, which was
    # recorded but refused and why, the contradictions, the residual uncertainty,
    # and the status the audit read before it held the claim back (``base_status``).
    evidence_audit = models.JSONField(default=dict, blank=True)
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        constraints = [
            # Only ONE CURRENT version per claim identity -- current meaning
            # currently believed AND currently effective. Superseded versions
            # (valid_to set) and retroactive ones (effective_to set) are both
            # exempt, keeping full history on both axes.
            #
            # The effective half is what lets a late-arriving observation be
            # recorded at all: without it, a claim learned today about a window
            # that closed yesterday would collide with today's claim on this
            # constraint, and the only ways out would be to overwrite today's
            # claim or to drop the observation. Both lose a fact.
            models.UniqueConstraint(
                fields=["deployment", "fingerprint"],
                condition=Q(valid_to__isnull=True) & Q(effective_to__isnull=True),
                name="uq_current_claim",
            ),
        ]
        indexes = [
            models.Index(fields=["deployment", "status"]),
            models.Index(fields=["deployment", "claim_type"]),
            # A deployment's CURRENT versions (``current()``: neither column set),
            # found by key. Through the deployment index alone every read of the
            # current claims -- the decision's, the re-derive's staleness pass --
            # walked every version the deployment ever had, so its cost grew with
            # the claims' history rather than with the claims (Phase 5 item 3).
            models.Index(fields=["deployment", "valid_to", "effective_to"], name="assurance_claim_current"),
        ]

    def __str__(self) -> str:
        return f"{self.get_claim_type_display()}: {self.get_status_display()}"

    @property
    def is_stale(self) -> bool:
        """Whether a CURRENT claim's evidence has expired — last observed longer
        ago than :data:`assurance.change.EVIDENCE_TTL_DAYS`, so a re-verify is due
        before it is read as current. A superseded version is history, not a live
        claim, so it is never itself "stale"."""
        from .change import EVIDENCE_TTL_DAYS, age_days

        if self.valid_to is not None:
            return False
        days = age_days(self, timezone.now())
        return days is not None and days >= EVIDENCE_TTL_DAYS


# ---------------------------------------------------------------------------
# ClaimEvent — one attributed step in an assurance claim's lifecycle (SPINE)
# ---------------------------------------------------------------------------


class ClaimAuditWeighing(models.Model):
    """The whole per-item weighing of a claim version's evidence audit (issue #333,
    round 3): every admitted and refused item, every contradiction, supersession
    and residual line. The claim's ``evidence_audit`` carries a bounded summary of
    it (``assurance.evidence_audit.audit_summary``).

    Its own table, so no read of a claim row loads it -- not a claim list, not the
    decision's reads, not a ``select_related("claim")``, not a stop, which rewrites
    the summary only. Every claim read served these lists whole (1.1 MB at 10,000
    items) and a stop rewrote them. Read only by the evidence route, for the items
    on its page."""

    claim = models.OneToOneField(
        AssuranceClaim, on_delete=models.CASCADE, primary_key=True, related_name="audit_weighing"
    )
    items = models.JSONField(default=dict, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"audit weighing of claim {self.claim_id}"


class ClaimEvent(models.Model):
    """One attributed lifecycle step of an :class:`AssuranceClaim`.

    Every status change on a claim — a machine derivation, a human transition, a
    supersede, a revoke — writes one of these, so a claim's lifecycle is a durable,
    attributed audit trail: who moved it, from where to where, and why. It mirrors
    :class:`RemediationEvent` exactly rather than inventing a second attribution
    mechanism. ``from_status`` is blank only for a synthetic seed event (a claim's
    first appearance, ``∅ → status``); ``actor`` is null for a machine derivation,
    which reads as "not human-attributed", never as "no one did it" -- and null as
    well for a person's event whose account has since been removed. ``by_person``
    and ``actor_username``, written with the event, say which (round 5, B2)."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    claim = models.ForeignKey(
        AssuranceClaim, on_delete=models.CASCADE, related_name="events"
    )
    from_status = models.CharField(
        max_length=32, choices=AssuranceClaim.ClaimStatus.choices, blank=True
    )
    to_status = models.CharField(
        max_length=32, choices=AssuranceClaim.ClaimStatus.choices
    )
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="claim_events",
    )
    # Whether a person made this event, and the name their account had when they
    # did -- written once, when the event is (:meth:`save`), and never read back off
    # the account. ``actor`` above is nulled when the account is deleted; these are
    # not, so the attribution outlives it. Every "is this a person's move" check
    # reads ``by_person`` (``assurance.claims._persons_move``): it read ``actor``,
    # and removing an operator (DELETE /api/accounts/users/<id>/, 204) turned every
    # stop they had made into the machine's -- the next re-derive lifted each one,
    # with no event naming anyone (round 5, B2).
    by_person = models.BooleanField(default=False, editable=False)
    actor_username = models.CharField(max_length=150, blank=True, default="", editable=False)
    # A person's stop carried to the version a re-derive opened: the person's OWN
    # act it carries (never a carried copy of it), so a chain of carries names the
    # original stop and its note is that stop's note once, not a chain of suffixes
    # clipped away (round 5, B1).
    carried_from = models.ForeignKey(
        "self", on_delete=models.SET_NULL, null=True, blank=True, related_name="+", editable=False
    )
    note = models.TextField(blank=True)
    # What moved the claim, where that is not a derive, a person, or any of the
    # older writers (all blank). The evidence audit marks its own moves, so a
    # status a person set and the audit then held back is still read as the
    # person's once the evidence holding it is resolved.
    cause = models.CharField(max_length=32, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    #: :attr:`cause` on a move the evidence audit made (:mod:`assurance.evidence_audit`).
    CAUSE_EVIDENCE_AUDIT = "evidence_audit"
    #: :attr:`cause` on a person's attributed transition that left the status it
    #: shows where it was: a contradiction of a claim its evidence already held at
    #: CONTRADICTED, a downgrade to the status an evidence hold already shows, a
    #: stop on a claim already withdrawn. It moved the claim's READING (the one
    #: under any hold), so it is read as a person's move, where every other
    #: same-status event -- a retest opened, a legal ruling -- is not.
    CAUSE_PERSON_READING = "person_reading"

    class Meta:
        ordering = ["created_at"]
        indexes = [models.Index(fields=["claim", "created_at"])]

    def save(self, *args, **kwargs):
        # An event a person's account made is a person's, recorded as the event is
        # written: the flag and the account's name then stand whatever happens to the
        # account. Never cleared here -- a carried stop names the person with no
        # account row left to point at.
        if self._state.adding and self.actor_id is not None:
            self.by_person = True
            if not self.actor_username:
                self.actor_username = (getattr(self.actor, "username", "") or "")[:150]
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.from_status or '∅'} → {self.to_status} on claim {self.claim_id}"


# ---------------------------------------------------------------------------
# ClaimEvidence — one scan-derived evidence object recorded against a claim (#333)
# ---------------------------------------------------------------------------


class ClaimEvidence(models.Model):
    """One evidence object recorded against an assurance claim, and what it names.

    The SPINE record (issue #333) binds ten areas to each evidence object --
    Identity, Authority, Inputs, Action, Execution, Observation, Finding,
    Responsibility, Repair, Claim -- and :func:`assurance.evidence_audit.evidence_record`
    reads them back off this row, every area present, the ones nothing recorded
    reading ``unknown``. The columns are the areas the audit decides on; ``areas``
    holds the four it only carries (action, execution, finding, repair).

    RECORDED IS NOT LOAD-BEARING. Anything may be recorded; what carries weight is
    decided by :func:`assurance.evidence_audit.classify` each time a claim is
    audited, against the claim as it stands then. Evidence the target authored,
    evidence past its expiry or taken against inputs that have since moved,
    evidence naming another deployment, claim, component or served route, and
    evidence whose only warrant is a signature is kept here and refused there, with
    the reason.

    Bound to the claim's IDENTITY (``claim_fingerprint``), not to one version: a
    re-derive that opens a new version for the same inputs must not shed the
    contradiction recorded against the last one. Whether an item is about the
    version being audited is what ``subject_inputs`` answers.
    """

    class Origin(models.TextChoices):
        # An observer independent of the system under assurance: an Athena or
        # Achilles scan, an assessor. The only origin that can carry weight.
        INDEPENDENT = "independent", "Independent observer"
        OPERATOR = "operator", "Deploying organisation's operator"
        VENDOR = "vendor", "Vendor / provider"
        # The system under assurance itself: its own logs, its self-report, a
        # verdict its own agent wrote. Recorded, never load-bearing.
        TARGET = "target", "The system under assurance itself"
        UNKNOWN = "unknown", "Unknown"

    class AccountKind(models.TextChoices):
        # Which KIND of account acted. Never a person: an account registered to a
        # person is still an account, and a key, a token or a session can act for
        # it with nobody at the keyboard.
        HUMAN_USER = "human_user", "Account registered to a person"
        SERVICE_ACCOUNT = "service_account", "Service account"
        UNKNOWN = "unknown", "Unknown"

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    # Where it was recorded: the deployment whose claim it was recorded against.
    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="claim_evidence"
    )
    claim_fingerprint = models.CharField(max_length=64, db_index=True)
    # The version that was current when it was recorded -- provenance only; the
    # audit reads the identity above.
    recorded_against = models.ForeignKey(
        AssuranceClaim, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )

    # Identity -- what the evidence says it is about. Blank means it names nothing,
    # which is never read as naming this claim.
    subject_deployment = models.CharField(max_length=64, blank=True)
    subject_claim_type = models.CharField(max_length=32, blank=True)
    subject_asset = models.CharField(max_length=64, blank=True)
    subject_route = models.CharField(max_length=64, blank=True)
    # Inputs -- the claim input fingerprint it was taken against.
    subject_inputs = models.CharField(max_length=64, blank=True)

    # Authority -- who produced these bytes, and whether a signature over them
    # verified. A signature is provenance: it never makes the content true.
    origin = models.CharField(max_length=16, choices=Origin.choices, default=Origin.UNKNOWN)
    signer = models.CharField(max_length=255, blank=True)
    signature_verified = models.BooleanField(default=False)
    content_digest = models.CharField(max_length=128, blank=True)

    # Observation -- what it says, how strongly, when, and the independent check of
    # the state it asserts. An item with no state check asserts an effect nobody
    # looked at.
    outcome = models.CharField(max_length=32, choices=ClaimVerdict.choices)
    evidence_class = models.CharField(
        max_length=32, choices=EvidenceClass.choices, default=EvidenceClass.UNKNOWN
    )
    observed_at = models.DateTimeField(null=True, blank=True)
    state_check_ref = models.CharField(max_length=255, blank=True)
    state_checked_at = models.DateTimeField(null=True, blank=True)

    # Claim -- the conditions it holds under, what it leaves uncertain, when it
    # expires, and what invalidated it.
    conditions = models.JSONField(default=list, blank=True)
    residual_uncertainty = models.JSONField(default=list, blank=True)
    expires_at = models.DateTimeField()
    invalidated_at = models.DateTimeField(null=True, blank=True)
    invalidation_reason = models.TextField(blank=True)
    invalidated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    # Who invalidated it, as the account was named when it acted -- written once, by
    # assurance.evidence_audit.invalidate_claim_evidence, and what the record reads
    # back. The foreign key above is nulled when the account is deleted; this is
    # not, so the attribution survives the account. An item marked invalidated
    # with no name here retired nothing (assurance.evidence_audit).
    invalidated_by_username = models.CharField(max_length=150, blank=True, default="", editable=False)
    superseded_by = models.ForeignKey(
        "self", on_delete=models.SET_NULL, null=True, blank=True, related_name="supersedes"
    )
    # Why it was replaced (:mod:`assurance.replaced_why`); both empty: no reason was kept.
    replaced_reason = models.CharField(max_length=32, blank=True, default="", editable=False)
    replaced_why = models.TextField(blank=True, default="", editable=False)

    # Responsibility -- account, device, organisation and person, each its own
    # fact. ``actor_human`` is set only with ``human_identified_by``: a signed
    # commit or a service account's action names an account, never a person.
    actor_account = models.CharField(max_length=255, blank=True)
    actor_account_kind = models.CharField(
        max_length=16, choices=AccountKind.choices, default=AccountKind.UNKNOWN
    )
    actor_device = models.CharField(max_length=255, blank=True)
    actor_organization = models.CharField(max_length=255, blank=True)
    actor_human = models.CharField(max_length=255, blank=True)
    human_identified_by = models.CharField(max_length=255, blank=True)
    # The platform account that recorded the row, which is not who produced it.
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )

    # Action, Execution, Finding, Repair -- carried, not decided on.
    areas = models.JSONField(default=dict, blank=True)
    summary = models.TextField(blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["created_at", "pk"]
        indexes = [models.Index(fields=["deployment", "claim_fingerprint"])]

    def __str__(self) -> str:
        return f"{self.origin} {self.outcome} evidence on claim {self.claim_fingerprint[:12]}"


# ---------------------------------------------------------------------------
# RetestRequirement — a claim invalidated by a change owes a retest (SPINE)
# ---------------------------------------------------------------------------


class LatentCondition(models.Model):
    """A specific, named future change that would falsify a claim that is safe today
    (Phase 2 item 9).

    :mod:`assurance.invalidation` answers "has something changed?" by comparing
    fingerprints. That is reactive and coarse: it tells you the state moved, after
    it moved, without naming which of the claim's stated preconditions gave way.
    ``AssuranceClaim.invalidation_conditions`` already names those preconditions --
    in prose, which nothing evaluates.

    This makes one of them checkable. A claim is often safe *because* a specific
    precondition does not hold ("the exfiltration path is contained by the absence
    of an external-write permission"). Naming that precondition as a row lets the
    platform watch for exactly it and invalidate the moment it becomes true --
    ahead of a release, rather than discovered afterwards by generic drift.

    Three properties keep it honest:

    **It predicts nothing.** A condition is a declared precondition with a closed
    ``kind`` something can actually observe. It is not a forecast, a risk score, or
    a guess about an unnamed future attack. If nobody declared it, this mechanism
    says nothing about it -- generic drift detection remains the net for everything
    else, and the two are deliberately separate.

    **A condition that already holds is not latent.** Declaring one requires that
    it does NOT hold at declaration time, and the observed baseline is recorded.
    A "latent" condition that was already true would fire instantly and read as a
    prediction come true, when it was a present fact nobody checked.

    **Unobservable is not safe.** If the subject cannot be seen -- the principal
    was deleted, the boundary row is gone -- the condition goes UNOBSERVABLE, never
    "still does not hold". A precondition we have lost sight of is a hole in
    coverage, and the posture reports it as one. This is the silent zero the rest
    of this codebase keeps finding: an absent reading that passes for a safe one.
    """

    class Kind(models.TextChoices):
        # A CLOSED vocabulary, on purpose. Every member is a question the stored
        # state can actually answer; free text would let an operator declare a
        # condition nothing can ever evaluate, which is worse than no condition at
        # all because it reads as covered.
        PRINCIPAL_GAINS_CAPABILITY = (
            "principal_gains_capability",
            "A named principal gains a named capability",
        )
        PRINCIPAL_BECOMES_PRIVILEGED = (
            "principal_becomes_privileged",
            "A named principal becomes privileged",
        )
        ASSET_APPEARS = "asset_appears", "An asset with a given name appears"
        ASSET_BECOMES_UNMANAGED = (
            "asset_becomes_unmanaged",
            # Widened with the predicate behind it, not after it. This used to
            # read "unmanaged or unknown" and fire on exactly those two, so a
            # component a person flagged high-risk, or marked retired but still
            # reachable, left governance without tripping the condition an
            # operator had declared to hear about precisely that.
            "A named asset stops being governed (unmanaged, unknown, high risk "
            "or retired)",
        )
        BOUNDARY_ALLOWS = (
            "boundary_allows",
            "The data boundary starts permitting a named practice",
        )
        BOUNDARY_REGION_ADDED = (
            "boundary_region_added",
            "A named region is added to the approved boundary",
        )
        PROVIDER_POSTURE_CHANGES = (
            "provider_posture_changes",
            "A named provider's assertion for a named field changes",
        )
        POLICY_VERSION_CHANGES = (
            "policy_version_changes",
            "The assurance policy in force changes",
        )

    class State(models.TextChoices):
        # PENDING means "declared, observed not to hold as of last_evaluated_at".
        # It does NOT mean "will not happen" and it does not mean "safe" -- it
        # means this one named thing has not happened yet.
        PENDING = "pending", "Declared, not yet true"
        # Holds its claim at STALE, with a retest open, until a re-evaluation
        # finds the subject back at its baseline (it re-arms to PENDING) or a
        # person withdraws it. A re-derive does not clear it.
        FIRED = "fired", "Became true; claim invalidated"
        # We can no longer see the subject. Not safe, not fired: uncovered. Read
        # again on every evaluation, so a subject that comes back is watched again.
        UNOBSERVABLE = "unobservable", "Subject can no longer be observed"
        # The evaluator raised on it. Not safe, not pending: unwatched until an
        # evaluation completes. What was raised is kept by its type only, in
        # `last_error`; an exception's text can carry what it read.
        EVALUATION_FAILED = "evaluation_failed", "Its evaluation failed; not watched"
        # Withdrawn by a person -- kept rather than deleted so the record shows
        # that somebody decided to stop watching, and who.
        WITHDRAWN = "withdrawn", "Withdrawn"

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)

    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="latent_conditions"
    )
    # The claim this condition would falsify. CASCADE, mirroring ClaimEvent and
    # RetestRequirement: the condition is *about* this claim.
    claim = models.ForeignKey(
        "AssuranceClaim", on_delete=models.CASCADE, related_name="latent_conditions"
    )

    kind = models.CharField(max_length=40, choices=Kind.choices)
    # What the condition is about: a principal name, an asset name, a provider
    # name, a boundary practice. Required -- a condition with no subject is not a
    # named precondition, it is a worry.
    subject = models.CharField(max_length=255)
    # The value that would make it true: a capability key, a region code, a
    # provider field. Blank where the kind needs none (POLICY_VERSION_CHANGES).
    expected = models.CharField(max_length=255, blank=True)
    # Prose for a human, REQUIRED: the exact future change, in the words of
    # whoever knows why this claim is safe today. The row is what the machine
    # checks; this is what an operator reads at 3am.
    description = models.TextField()

    # What was observed at declaration time, proving the condition did not hold
    # then. Both the flag and the reading are kept: a baseline of "false" with no
    # reading behind it is an assertion, not an observation.
    baseline_observation = models.TextField(blank=True)

    state = models.CharField(
        max_length=20, choices=State.choices, default=State.PENDING, db_index=True
    )
    # When this condition was last actually evaluated. A PENDING condition that
    # has not been evaluated recently is not evidence of anything, and the posture
    # read surfaces this rather than implying continuous watch.
    last_evaluated_at = models.DateTimeField(null=True, blank=True)
    # What the evaluator saw the moment it fired, and when. Kept verbatim so the
    # retest can be defended without re-deriving the world.
    fired_at = models.DateTimeField(null=True, blank=True)
    fired_observation = models.TextField(blank=True)
    # The retest this firing opened. SET_NULL so trimming an obligation never
    # deletes the record that a declared precondition came true.
    fired_requirement = models.ForeignKey(
        "RetestRequirement",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="fired_by_conditions",
    )

    # When the evaluator last raised on this condition, and the type of what it
    # raised -- never its text. Cleared by the next evaluation that completes.
    last_error_at = models.DateTimeField(null=True, blank=True)
    # Defaulted in the database, as is `withdrawn_note`: a writer that predates the
    # column can still declare a condition.
    last_error = models.CharField(max_length=200, blank=True, default="", db_default="")

    declared_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="latent_conditions",
    )
    declared_at = models.DateTimeField(auto_now_add=True)
    # Who stopped watching, when, and why. Kept apart from `fired_observation`: a
    # fired condition can be withdrawn -- a person accepting the state it fired
    # on -- and the reason must not overwrite what was observed when it fired.
    withdrawn_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="withdrawn_latent_conditions",
    )
    withdrawn_at = models.DateTimeField(null=True, blank=True)
    withdrawn_note = models.TextField(blank=True, default="", db_default="")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-declared_at"]
        indexes = [models.Index(fields=["deployment", "state"])]
        constraints = [
            # One LIVE declaration per (claim, kind, subject, expected). A second
            # identical declaration is not a second risk. Live, not every row: a
            # watch a person withdrew is kept as a record, and it was unconditional,
            # so the same watch could never be declared again on that claim -- the
            # attempt was an IntegrityError, and the route answered 500. Spelled
            # out rather than read off `State`: Meta cannot see the class body.
            models.UniqueConstraint(
                fields=["claim", "kind", "subject", "expected"],
                condition=Q(state__in=["pending", "fired", "unobservable", "evaluation_failed"]),
                name="uq_latent_condition_declaration",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.get_kind_display()}: {self.subject} ({self.state})"


#: The states a latent condition is live in: re-read by every evaluation, carried to
#: its claim's next version, and unique per declaration. Everything but WITHDRAWN.
#: Pinned against the constraint above, which has to spell them out.
LATENT_LIVE_STATES = frozenset(
    {
        LatentCondition.State.PENDING,
        LatentCondition.State.FIRED,
        LatentCondition.State.UNOBSERVABLE,
        LatentCondition.State.EVALUATION_FAILED,
    }
)
#: The live states in which nobody can say, now, whether the precondition holds: the
#: subject cannot be read, or the evaluator raised. The decision reads these.
LATENT_UNREAD_STATES = frozenset(
    {LatentCondition.State.UNOBSERVABLE, LatentCondition.State.EVALUATION_FAILED}
)
#: The state in which a condition holds its claim: no better than STALE, with a retest
#: open, on every version of the claim, until it re-arms or a person withdraws it. The
#: decision reads this too -- on the claim, not only through the STALE mark and the
#: retest, which anything that writes a claim row or a retest can undo.
LATENT_HOLDING_STATES = frozenset({LatentCondition.State.FIRED})


class ChainBirth(models.Model):
    """When an engine's tamper-evident chain was born, held where the engine
    cannot reach it.

    The engine's chain carries its own integrity checks, and they are good: a
    deleted row breaks the walk, an edited head fails its mac, a restored older
    head is behind the watermark. All of them read the same SQLite file.

    So the one edit they cannot catch is the one that removes the file's memory
    of itself. Delete the scans, the head and the watermark, restart the engine,
    and it re-seeds: a fresh watermark at sequence zero and a genesis head with a
    GENUINE mac. Every check then agrees that an empty table is an intact chain,
    because from inside the file there is nothing left to disagree with. The
    chain key does not help -- a genesis mac over an empty chain is exactly what
    the real key computes.

    This row is the outside memory. The engine reports its ``birth_id`` (a digest
    over the chain name and the instant the chain was born); the control plane
    records it the first time and compares every time after. A chain that reports
    a birth_id different from the one on file was born twice, and a chain is born
    once.

    What this is NOT
    ----------------
    It is not prevention. Somebody who can delete the engine's database can also
    stop the engine reporting, and this row cannot make an engine talk. It
    detects, and detection is the honest claim: ``last_seen_at`` going stale is
    itself a fact a reader can act on, which is why it is recorded separately
    from ``first_registered_at``.

    It is not proof of the chain's contents either. It says this chain is the one
    we first saw, not that what is in it is true. The walk inside the engine still
    does that job; this only stops the walk being run against a new chain wearing
    the old one's name.
    """

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)

    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="chain_births"
    )
    # Which chain on that engine: the engine keeps several (scans, authority,
    # effects...). Kept because a re-birth of one is not a re-birth of all, and a
    # registry that collapsed them could not say which.
    chain = models.CharField(max_length=64)

    # The value the engine reports. Opaque here on purpose: the control plane
    # compares it, it does not recompute it, because recomputing would need the
    # engine's chain key and a registry holding that key is a registry that can
    # forge what it is checking.
    birth_id = models.CharField(max_length=128)
    # The instant the engine says the chain was born, carried for a human reading
    # the record. The comparison is on birth_id; this is the readable half.
    born_at = models.CharField(max_length=64, blank=True)

    # When we first accepted a birth for this (deployment, chain), and when we
    # last saw one matching it. Separate fields, deliberately: a registry that
    # only kept "last seen" could not tell a long-running chain from one that was
    # re-registered a minute ago.
    first_registered_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(default=timezone.now)
    # The highest sequence the engine has reported for this chain. Advanced only
    # upward: a report that goes backwards is a signal, not a correction.
    highest_seq = models.IntegerField(null=True, blank=True)

    # Set when a DIFFERENT birth_id arrived for a chain already on file. The row
    # keeps the ORIGINAL birth: overwriting it with the new one would destroy the
    # only evidence that anything happened, which is precisely the edit this
    # exists to survive.
    rebirth_seen_at = models.DateTimeField(null=True, blank=True)
    rebirth_birth_id = models.CharField(max_length=128, blank=True)
    rebirth_count = models.IntegerField(default=0)

    class Meta:
        ordering = ["deployment", "chain"]
        constraints = [
            # One birth on file per chain per deployment. The second distinct
            # birth is an event recorded ON this row, never a second row.
            models.UniqueConstraint(
                fields=["deployment", "chain"], name="uq_chain_birth_per_chain"
            ),
        ]
        indexes = [models.Index(fields=["deployment", "rebirth_seen_at"])]

    def __str__(self) -> str:
        state = "re-born" if self.rebirth_seen_at else "original"
        return f"{self.deployment_id}/{self.chain} ({state})"


class RetestRequirement(models.Model):
    """An open obligation to re-test a claim because the system it was true *of*
    has changed — the SPINE Phase 2 temporal / INVALIDATES backbone.

    A :class:`AssuranceClaim` is true of a system state (``system_fingerprint``).
    When a change moves that state, the claim's evidence no longer reflects what is
    running: a retest is due before the claim may be read as current. Rather than
    silently flip a status — and never a fabricated "still passes" — that obligation
    is recorded here as a **durable, attributed fact**: which claim was invalidated,
    why (``reason``), when it opened, who opened it (``actor``, null = the machine),
    and — once a fresh derivation rebinds the claim to the new state — the new claim
    version that satisfied it (``resolving_claim``) and when (``resolved_at``).

    It mirrors :class:`RemediationEvent` / :class:`ClaimEvent`'s attribution pattern
    (actor + note + ordered timestamps) rather than inventing a second mechanism,
    and it is honest by construction:

    - Opening a requirement never itself reads as a pass; the invalidated claim is
      moved *away* from a pass (marked STALE — "a retest is due") through the
      existing Phase 1 seam, never to a new "invalid but passing" state.
    - Only ONE requirement is open per claim identity at a time (the partial unique
      constraint below plus the engine's idempotence guard), so re-running the
      invalidation engine never opens a duplicate obligation.
    - A requirement is resolved only when a fresh :func:`assurance.claims.derive_claims`
      produces a new current version bound to the changed state — a machine no
      longer flagging drift is not proof of a retest; a re-derivation that rebinds
      is. ``resolving_claim`` records exactly which version answered it.

    The ``claim`` FK points at the *version that was invalidated* (a durable record
    of what drifted); ``resolving_claim`` is SET_NULL so trimming a newer version
    never deletes the obligation's history."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    # The owning deployment — CASCADE, so the obligation lives and dies with the
    # system under assurance, and reads scope on it exactly like the other rows.
    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="retest_requirements"
    )
    # The claim version that was invalidated. CASCADE, mirroring ClaimEvent's
    # owning relationship to its claim: the obligation is *about* this claim.
    claim = models.ForeignKey(
        AssuranceClaim, on_delete=models.CASCADE, related_name="retest_requirements"
    )
    # The new current version that satisfied the retest, once a fresh derivation
    # rebound the claim to the changed state. SET_NULL so trimming that newer
    # version never deletes this durable obligation; null while still open.
    resolving_claim = models.ForeignKey(
        AssuranceClaim,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="resolves_retests",
    )
    # Why the retest is owed, in honest, non-sensitive words (e.g. "System
    # fingerprint changed"). Never raw payloads, secrets, or target material.
    reason = models.TextField(blank=True)
    # The system fingerprint that TRIGGERED the retest — the changed state the
    # claim must be re-evaluated against. Provenance, binding the obligation to the
    # state drift that opened it, the way a claim binds to its system_fingerprint.
    triggering_system_fingerprint = models.CharField(max_length=64, blank=True)
    # Who opened it. SET_NULL so removing a user never deletes the trail; null
    # reads as "the machine opened this", never as "no one did it".
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="opened_retest_requirements",
    )
    opened_at = models.DateTimeField(default=timezone.now)
    # When the invalidated claim was last derived, as of the moment this opened.
    # A re-derivation of that same version (the change was reverted) answers the
    # retest only once the claim has been read again since -- judged on the
    # claim's own clock, so a requirement opened under a backdated `now` cannot
    # be satisfied by a derive that happened before it. Null on rows opened before
    # this field existed, which fall back to `opened_at`.
    claim_seen_at = models.DateTimeField(null=True, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-opened_at"]
        constraints = [
            # At most ONE OPEN retest requirement per invalidated claim version, so
            # re-running the invalidation engine never opens a duplicate obligation
            # for the same open drift. Resolved rows (resolved_at set) are exempt,
            # keeping full history — and the engine's identity-level idempotence
            # guard (assurance.invalidation) covers the same claim across versions.
            models.UniqueConstraint(
                fields=["claim"],
                condition=Q(resolved_at__isnull=True),
                name="uq_open_retest_per_claim",
            ),
        ]
        indexes = [
            models.Index(fields=["deployment", "resolved_at"]),
            models.Index(fields=["claim", "resolved_at"]),
        ]

    def __str__(self) -> str:
        state = "open" if self.resolved_at is None else "resolved"
        return f"Retest [{state}] for claim {self.claim_id}"

    @property
    def is_open(self) -> bool:
        """Whether the obligation is still outstanding — no fresh derivation has
        yet rebound the claim to the changed state and satisfied it."""
        return self.resolved_at is None


# ---------------------------------------------------------------------------
# RetestClosureEvidence — what a retest-gated closure stands on
# ---------------------------------------------------------------------------


class RetestClosureEvidence(models.Model):
    """One retest run behind a retest-gated closure (``assurance.retest_closure``).

    ``fixtures`` holds the four fixture classes -- ``vulnerable``, ``repaired``,
    ``benign``, each ``{"ran": bool, "outcome": "passed"|"failed"|"errored"}``, and
    ``incomplete_repair``, one such run per named pattern -- as one JSON document
    rather than nine child rows: the gate reads and judges the run whole, a record
    is written once and never edited, and a document that does not have that shape
    is itself a refusal ("unreadable"), where child rows could be half-written.
    ``origin`` and ``content_digest`` carry provenance as :class:`ClaimEvidence`
    does. Append-only: the latest record for a finding is the one the gate reads,
    so a later run that was fooled outranks an earlier one that was not."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="closure_evidence")
    fixtures = models.JSONField(default=dict, blank=True)
    origin = models.CharField(
        max_length=16, choices=ClaimEvidence.Origin.choices, default=ClaimEvidence.Origin.UNKNOWN
    )
    # Digest of the retest run's own artifact (its log, its report): provenance,
    # never the artifact itself.
    content_digest = models.CharField(max_length=128, blank=True)
    summary = models.TextField(blank=True)
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    created_at = models.DateTimeField(default=timezone.now)
    # The replay this run came from, as the engine service sent it
    # (assurance.closure_evidence): Minotaur-Backend's remediation replay row, whose
    # ``fixtures`` are this record's. Null for a record made without one, which the
    # gate judges as it always did; a record that carries one is held to it too.
    document = models.JSONField(null=True, blank=True)

    class Meta:
        ordering = ["created_at", "pk"]
        indexes = [models.Index(fields=["finding", "created_at"])]

    def __str__(self) -> str:
        return f"{self.origin} retest closure evidence for finding {self.finding_id}"


class ClosureEvidenceForward(models.Model):
    """One closure record's document on its way to Minotaur-Backend's
    remediation-outcomes dataset (``assurance.closure_forward``): queued in the
    record's own transaction, sent after it commits, and kept so a send that did not
    land is retried and one that did is never sent again. One per record."""

    class Status(models.TextChoices):
        PENDING = "pending", "Queued, not yet sent"
        SENDING = "sending", "Being sent"
        SENT = "sent", "Recorded by Minotaur"
        FAILED = "failed", "Certainly not recorded; retried"
        UNKNOWN = "unknown", "May have been recorded; retried only when asked"
        REFUSED = "refused", "Minotaur cannot read it; never retried"

    id = models.BigAutoField(primary_key=True)
    record = models.OneToOneField(RetestClosureEvidence, on_delete=models.CASCADE, related_name="forward")
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    attempts = models.PositiveIntegerField(default=0)
    last_error = models.TextField(blank=True)
    # The row Minotaur recorded, by its id, once sent.
    dataset_row_id = models.BigIntegerField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        indexes = [models.Index(fields=["status", "updated_at"])]

    def __str__(self) -> str:
        return f"closure evidence forward {self.pk} ({self.status})"


# ---------------------------------------------------------------------------
# RepairContract — what a repair must eliminate and must preserve, agreed first
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# RetestCheck — the engine's retest verdict, pulled and recorded; NOT closure evidence
# ---------------------------------------------------------------------------


class RetestCheck(models.Model):
    """One retest run's verdict, PULLED from the engine by this backend with its operator
    key and recorded against the finding it was retested for
    (``assurance.retest_checks``; owner decision 8).

    NOT closure evidence, and it closes nothing. The engine's ``closed`` is "an absence
    on a retest that looked, not proof of a fix": it carries no fixture class, no replay
    variant, no remediation kind and no contract, so the closure gate
    (``assurance.retest_closure``) never reads it, no :class:`RetestClosureEvidence` is
    made of it, nothing is forwarded to Minotaur's dataset, and no field of the
    :class:`Finding` moves for it -- not ``status``, not ``last_seen`` (a ``still_open``
    check is a sighting on a retest scan this record never ingested; the row carries its
    date), not the retest flag, not ``remediation_state``. Append-only, one row per
    engine run (``engine_run_id`` is unique: a second collect of the same run is the same
    row), naming what its identity stood on -- the twin, the scan run it was listed under
    -- with the engine's words kept as the scan says them, the target's login withheld
    (``detail``, ``raw``)."""

    class State(models.TextChoices):
        #: The run completed, and its verdict is the one it filed.
        COMPLETED = "completed", "Completed"
        #: The run was stopped after its check was filed: the verdict stands, and the
        #: stop is said (``stopped_after_recording``).
        ABORTED = "aborted", "Aborted after recording its check"

    id = models.BigAutoField(primary_key=True)
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="retest_checks")
    # The engine's registry id for the retest run: what a Stop names, and what the run
    # is read by (GET /api/scans/{run_id}). One row per run.
    engine_run_id = models.CharField(max_length=64, unique=True)
    # The scan record the retest produced on the engine, as it named it; null when it
    # named none.
    scan_record_id = models.CharField(max_length=64, null=True, blank=True)
    # The decision twin that was retested, and the SCAN run it was listed under -- the
    # run a PentestScan of this record names as engine_run_id, which is how the finding
    # was told.
    twin_id = models.IntegerField()
    twin_run_id = models.CharField(max_length=64)
    # The verdict as the engine sent it, and whether it is one this backend knows
    # (closed, still_open, inconclusive).
    verdict = models.CharField(max_length=32)
    verdict_known = models.BooleanField()
    # The engine's reading, at most retest_checks.MAX_DETAIL_CHARS, the target's login
    # withheld.
    detail = models.TextField(blank=True)
    inventory_digest = models.CharField(max_length=128, blank=True)
    # When the engine filed its check, by its own clock; null when it did not say.
    engine_checked_at = models.DateTimeField(null=True, blank=True)
    state = models.CharField(max_length=16, choices=State.choices)
    # Whether the run was stopped after its check was filed (ABORTED): the verdict was
    # recorded before the stop landed. Null only where the run's end was not read.
    stopped_after_recording = models.BooleanField(null=True, blank=True)
    collected_at = models.DateTimeField(default=timezone.now)
    collected_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    # The engine's result object for the run, the target's login withheld: provenance.
    raw = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-collected_at", "-pk"]
        indexes = [models.Index(fields=["finding", "collected_at"])]

    def __str__(self) -> str:
        return f"retest check {self.verdict} for finding {self.finding_id} (run {self.engine_run_id})"


# ---------------------------------------------------------------------------
# RepairVerification — one property's repair, its attack retest and its control
# ---------------------------------------------------------------------------


class RepairVerificationQuerySet(HistoryQuerySet):
    """A recorded verification is never edited and never deleted on its own: a queryset
    ``update``, ``bulk_update``, ``delete`` or upsert is refused
    (:mod:`assurance.append_only`). It goes only with its finding (the cascade)."""

    rewritten = "a repair verification is never edited: record a new one"
    deleted = "a repair verification is never deleted: record a new one"

    @property
    def refused(self):
        from .repair_states import VerificationIsAppendOnly

        return VerificationIsAppendOnly


class RepairVerification(models.Model):
    """One property of a finding's repair as recorded (``assurance.repair_states``): what
    the repair is (a root fix, a compensating control, or not applicable, with its
    reason), the attack's retest and the legitimate-work control. The repair state is
    derived from it, never stored.

    Append-only: never edited, never deleted on its own, never overwritten by a fresh
    instance carrying its key. The latest row of each property is the one read; a change
    is a new row."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    # Read (and prefetched) as finding.repair_verifications, which never moves a row
    # (assurance.append_only).
    finding = HistoryForeignKey(Finding, on_delete=models.CASCADE, related_name="repair_verifications")
    property = models.CharField(max_length=128)
    kind = models.CharField(max_length=32)
    attack_retest = models.CharField(max_length=16, default="not_run")
    legitimate_control = models.CharField(max_length=16, default="missing")
    reason = models.TextField(blank=True, default="")
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    recorded_at = models.DateTimeField(default=timezone.now)

    objects = RepairVerificationQuerySet.as_manager()

    class Meta:
        ordering = ["finding_id", "recorded_at", "id"]
        indexes = [models.Index(fields=["finding", "property", "recorded_at"])]

    def __str__(self) -> str:
        return f"repair verification of {self.property} ({self.kind}) for finding {self.finding_id}"

    def save(self, *args, **kwargs):
        from .repair_states import VerificationIsAppendOnly, validate

        # An INSERT and nothing else (assurance.append_only).
        kwargs = insert_only(self, kwargs, VerificationIsAppendOnly("a repair verification is never edited"))
        validate(
            property_name=self.property, kind=self.kind, attack_retest=self.attack_retest,
            legitimate_control=self.legitimate_control, reason=self.reason,
        )
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        from .repair_states import VerificationIsAppendOnly

        raise VerificationIsAppendOnly("a repair verification is never deleted: record a new one")


# ---------------------------------------------------------------------------
# ClaimFooting — what a claim version ran on and rests on (item 48)
# ---------------------------------------------------------------------------


class ClaimFootingQuerySet(HistoryQuerySet):
    """A recorded footing is never edited and never deleted on its own: a queryset
    ``update``, ``bulk_update``, ``delete`` or upsert is refused
    (:mod:`assurance.append_only`). It goes only with its claim (the cascade)."""

    rewritten = "a claim's footing is never edited: record a new one"
    deleted = "a claim's footing is never deleted: record a new one"

    @property
    def refused(self):
        from .claim_footing import FootingIsAppendOnly

        return FootingIsAppendOnly


class ClaimFooting(models.Model):
    """What one claim version ran on and rests on (``assurance.claim_footing``): the
    served route of each serving component it ran on (``ran_on``: the asset's uuid to
    its route fingerprint, the model and the adapter among the route's fields), and the
    claims it was derived from (``rests_on``: their uuids). Whether the claim still
    stands, is narrowed or is withdrawn is read from it at every read, never stored.

    Append-only: never edited, never deleted on its own. The latest footing of a claim
    version is the one read."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    # No reverse accessor: nothing reads one, and none can move a recorded footing.
    claim = models.ForeignKey("AssuranceClaim", on_delete=models.CASCADE, related_name="+")
    deployment = models.ForeignKey(Deployment, on_delete=models.CASCADE, related_name="+")
    ran_on = models.JSONField(default=dict, blank=True)
    rests_on = models.JSONField(default=list, blank=True)
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    recorded_at = models.DateTimeField(default=timezone.now)

    objects = ClaimFootingQuerySet.as_manager()

    class Meta:
        ordering = ["deployment_id", "recorded_at", "id"]
        indexes = [models.Index(fields=["deployment", "recorded_at"])]

    def __str__(self) -> str:
        return f"footing of claim {self.claim_id}"

    def save(self, *args, **kwargs):
        from .claim_footing import FootingIsAppendOnly, validate

        kwargs = insert_only(self, kwargs, FootingIsAppendOnly("a claim's footing is never edited"))
        validate(claim_uuid=str(self.claim.uuid), ran_on=self.ran_on, rests_on=self.rests_on)
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        from .claim_footing import FootingIsAppendOnly

        raise FootingIsAppendOnly("a claim's footing is never deleted: record a new one")


class RepairContractQuerySet(HistoryQuerySet):
    """An agreed contract is never edited and never deleted on its own: a queryset
    ``update``, ``bulk_update``, ``delete`` or upsert is refused
    (:mod:`assurance.repair_contract`, :mod:`assurance.append_only`). A contract goes
    only with its finding (the foreign key's cascade)."""

    rewritten = "a repair contract is never edited: agree a new version"

    @property
    def refused(self):
        from .repair_contract import ContractIsAppendOnly

        return ContractIsAppendOnly

    def update(self, **kwargs):
        from .repair_contract import ContractIsAppendOnly

        raise ContractIsAppendOnly("a repair contract is never edited: agree a new version")

    def bulk_update(self, objs, fields, batch_size=None):
        from .repair_contract import ContractIsAppendOnly

        raise ContractIsAppendOnly("a repair contract is never edited: agree a new version")

    def delete(self):
        from .repair_contract import ContractIsAppendOnly

        raise ContractIsAppendOnly("a repair contract is never deleted: agree a new version")

    delete.queryset_only = True


class RepairContract(models.Model):
    """One agreed version of a finding's repair contract (``assurance.repair_contract``):
    the prohibited effect the repair must eliminate and the legitimate behaviours it
    must preserve, agreed before any fix is worked on.

    Append-only and versioned per finding (1, 2, ...): never edited, never deleted on
    its own, never overwritten by a fresh instance carrying its key; a change is a new
    version and the latest is current. ``content_digest``
    is ``sha256:`` over the canonical JSON of ``{finding_ref, version,
    prohibited_effect, preserved_behaviours}``, computed on the save that creates the
    row and never taken from a caller."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    # Read (and prefetched) as finding.repair_contracts, which never moves a contract
    # (assurance.append_only).
    finding = HistoryForeignKey(Finding, on_delete=models.CASCADE, related_name="repair_contracts")
    version = models.PositiveIntegerField()
    prohibited_effect = models.TextField()
    preserved_behaviours = models.JSONField(default=list)
    # The properties a repair verification may be recorded for (owner, 1 Dec); none on
    # every contract agreed before it existed (assurance.repair_contract).
    properties = models.JSONField(default=list, blank=True)
    agreed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    agreed_at = models.DateTimeField(default=timezone.now)
    content_digest = models.CharField(max_length=71, editable=False)

    objects = RepairContractQuerySet.as_manager()

    class Meta:
        ordering = ["finding_id", "version"]
        constraints = [
            models.UniqueConstraint(fields=["finding", "version"], name="uq_repair_contract_finding_version"),
            models.CheckConstraint(condition=models.Q(version__gte=1), name="repair_contract_version_from_one"),
        ]

    def __str__(self) -> str:
        return f"repair contract v{self.version} for finding {self.finding_id}"

    def save(self, *args, **kwargs):
        from .repair_contract import ContractIsAppendOnly, content_digest, validate

        # An INSERT and nothing else (assurance.append_only): a new instance carrying a
        # recorded contract's key fails on the key rather than overwriting that contract.
        refusal = ContractIsAppendOnly("a repair contract is never edited: agree a new version")
        kwargs = insert_only(self, kwargs, refusal)
        validate(self.prohibited_effect, self.preserved_behaviours, self.properties)
        self.content_digest = content_digest(
            str(self.finding.uuid), self.version, self.prohibited_effect, self.preserved_behaviours,
            self.properties,
        )
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        from .repair_contract import ContractIsAppendOnly

        raise ContractIsAppendOnly("a repair contract is never deleted: agree a new version")


# ---------------------------------------------------------------------------
# DeclaredComponent — the customer's declared architecture (SPINE Stage 3)
# ---------------------------------------------------------------------------


class ServedRouteNote(models.Model):
    """The served route the platform last noted for a deployment, and since when.

    A chain outcome is evidence about the route that served when it was observed
    (:mod:`assurance.served_route`), and the stored graph is a record of the route
    serving NOW -- it keeps no history. This row is the one piece of history the
    binding needs: the route last noted and the instant it was first noted. An
    outcome observed at or after ``since`` was observed while that route served, as
    far as the record shows; one observed before it cannot be bound to it.

    ``since`` is when the platform NOTICED, which is at or after the change it
    records. So a late notice only ever errs one way: an outcome from between the
    change and the notice reads as unbound, and floors, rather than as evidence
    about a route it may not have exercised.

    Its own row rather than two columns on :class:`Deployment`, whose ``save()``
    writes every loaded column: an instance held across a change would write the
    old route back with the old instant, and the next outcome would be bound to a
    route that no longer serves.
    """

    id = models.BigAutoField(primary_key=True)
    deployment = models.OneToOneField(
        Deployment, on_delete=models.CASCADE, related_name="served_route_note"
    )
    # `served_route.served_route_fingerprint` as last noted.
    fingerprint = models.CharField(max_length=64)
    # When that fingerprint was first noted: moved only when the fingerprint does.
    since = models.DateTimeField()

    def __str__(self) -> str:
        return f"route {self.fingerprint[:12]} since {self.since.isoformat()}"


class DeclaredComponent(models.Model):
    """One component the customer *declares* their AI system is built from.

    The AI-BOM (:func:`assurance.bom.build_ai_bom`) enumerates the **observed**
    architecture — every component discovery actually found. A DeclaredComponent is
    the other half: what the customer says *should* be there. Comparing the two
    (:func:`assurance.bom_drift.assess_bom_drift`) is how SPINE surfaces drift —
    "declared 3 tools / 1 provider / 1 MCP server, observed 5 tools / a fallback
    provider / 3 MCP servers" — and turns an undeclared (shadow) component into a
    finding and a contradiction of the "the BOM enumerates the full supply chain"
    claim.

    It mirrors :class:`Asset`'s taxonomy (same ``Kind``) and dedup key
    (deployment + kind + identifier) so declared and observed match on the same
    identity. The provider is named, not linked: a declaration is what the customer
    asserts, which may reference a vendor no :class:`Provider` row exists for yet.
    """

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="declared_components"
    )
    # Same taxonomy as the observed Asset, so declared and observed compare on a
    # shared vocabulary.
    kind = models.CharField(max_length=32, choices=Asset.Kind.choices, default=Asset.Kind.OTHER)
    name = models.CharField(max_length=255)
    # The declared component's stable identity (endpoint, ARN, tool name, ...),
    # matched against the observed asset's ``identifier``. Blank falls back to name.
    identifier = models.CharField(max_length=1024, blank=True)
    # The vendor the customer declares behind this component, by name — a
    # declaration references what the customer asserts, not necessarily a Provider
    # row that exists yet.
    provider_name = models.CharField(max_length=255, blank=True)
    note = models.TextField(blank=True)
    # Who declared it, kept for provenance. SET_NULL so removing a user never
    # deletes the declaration.
    declared_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="declared_components",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["deployment", "kind", "name"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "kind", "identifier"],
                name="uq_declared_deployment_kind_identifier",
            ),
        ]
        indexes = [models.Index(fields=["deployment", "kind"])]

    def __str__(self) -> str:
        return f"declared {self.name} ({self.get_kind_display()})"


# ---------------------------------------------------------------------------
# Commercial spine — per-tenant external-integration bindings
# ---------------------------------------------------------------------------
#
# A Deployment is the tenant boundary in this system of record: it is the unit a
# customer contract expands on, and every finding, asset and decision already
# hangs off it. So a "per-tenant" connector / posture binding is a per-deployment
# row — the deployment IS the tenant. The two bindings below carry the endpoint a
# connector or posture domain points at, in the clear, and the credential that
# reaches it, ENCRYPTED AT REST via :mod:`assurance.crypto`. The plaintext secret
# never lives in a column, never appears in ``endpoint``, and is decrypted only in
# memory at point of use. With no ``ASSURANCE_CREDENTIAL_KEY`` configured no secret
# can be stored at all, so every binding stays inert — the honesty invariant that
# an unconfigured environment behaves exactly as it does today.


class _CredentialBinding(models.Model):
    """Shared base for a per-deployment external-integration binding: the
    non-secret endpoint config, plus one encrypted credential. Abstract — the
    concrete bindings name their target (a connector, a posture domain) and how to
    build the target's config from ``endpoint`` + the decrypted secret."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    # Whether this binding is live. A disabled binding is inert (no push, no fetch)
    # exactly like an unconfigured one — a reversible off switch that keeps the
    # credential on file.
    enabled = models.BooleanField(default=True)
    # The non-secret endpoint / scoping fields (base URL, project key, table,
    # owner/repo, account, organisation, ...). NEVER the credential — the secret
    # rides only in ``secret_ciphertext`` and only ever encrypted.
    endpoint = models.JSONField(default=dict, blank=True)
    # The credential, Fernet-encrypted (see :mod:`assurance.crypto`). Blank means
    # "no credential on file". A plaintext secret is never written here.
    secret_ciphertext = models.TextField(blank=True, default="")
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True

    # -- secret handling (encrypted at rest, never in the clear) -----------

    @property
    def has_secret(self) -> bool:
        """Whether a credential is on file — the only thing an API ever reveals
        about the secret. Never the value itself."""
        return bool(self.secret_ciphertext)

    def set_secret(self, plaintext: str | None) -> None:
        """Encrypt and store a credential (or clear it when ``plaintext`` is
        falsy). Raises :class:`assurance.crypto.EncryptionUnavailable` when no key
        is configured, so a secret is never silently persisted in the clear — the
        caller checks :func:`assurance.crypto.encryption_available` first and keeps
        the binding inert instead."""
        from .crypto import encrypt_secret

        if plaintext:
            self.secret_ciphertext = encrypt_secret(plaintext)
        else:
            self.secret_ciphertext = ""

    def get_secret(self) -> str | None:
        """Decrypt the stored credential, in memory, at point of use. ``None`` when
        there is none, no key is configured, or the ciphertext cannot be decrypted
        (retired key / tampering) — every one of which leaves the binding inert."""
        from .crypto import decrypt_secret

        return decrypt_secret(self.secret_ciphertext or None)

    def __str__(self) -> str:  # never includes the secret
        target = getattr(self, self._target_field)
        state = "enabled" if self.enabled else "disabled"
        return f"{target} binding for {self.deployment_id} ({state})"


class ConnectorBinding(_CredentialBinding):
    """Per-deployment binding of one outbound connector to its endpoint + encrypted
    credential. This is what makes a connector *live* for a tenant: with an
    operational binding the manual push and the automated dispatch use it; with
    none (the default) the connector is inert exactly as it is today."""

    _target_field = "connector"

    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="connector_bindings"
    )
    # The connector registry name (``"jira"``, ``"servicenow"``, ...). Validated in
    # :meth:`clean` against the live registry rather than a frozen choices list, so
    # the two can never drift.
    connector = models.CharField(max_length=64)

    class Meta:
        ordering = ["deployment", "connector"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "connector"], name="uq_connector_binding_deployment"
            )
        ]
        indexes = [models.Index(fields=["deployment", "connector"])]

    def clean(self) -> None:
        from django.core.exceptions import ValidationError

        from .connectors import UnknownConnector, get_connector_class

        try:
            get_connector_class(self.connector)
        except UnknownConnector as exc:
            raise ValidationError({"connector": str(exc)}) from None

    def connector_class(self):
        from .connectors import get_connector_class

        return get_connector_class(self.connector)

    def build_config(self):
        """The connector's frozen config from this binding: endpoint fields + the
        decrypted secret. When no usable secret is available the config reports
        not-configured, so the connector stays inert."""
        return self.connector_class().config_from_binding(self.endpoint or {}, self.get_secret())

    def build_connector(self):
        from .connectors import build_connector

        return build_connector(self.connector, self.build_config())

    def is_operational(self) -> bool:
        """Whether this binding yields a *configured* connector — enabled, a
        decryptable credential on file, and every required endpoint field present.
        This is the per-tenant ``configured`` state the API reports and the gate the
        dispatcher checks before it ever touches a transport."""
        if not self.enabled:
            return False
        try:
            return bool(self.build_config().is_configured())
        except Exception:  # noqa: BLE001 — an unbuildable config is simply inert
            return False


class PostureBinding(_CredentialBinding):
    """Per-deployment binding of one posture domain (cloud / secrets / repo) to a
    real resource URL + encrypted read-credential. With an operational binding the
    posture read fetches and evaluates the live resource; with none (the default)
    the domain is inert — ``connected: false`` and the catalog only, exactly as
    today."""

    _target_field = "domain"

    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="posture_bindings"
    )
    # The posture-domain registry name (``"cloud"``, ``"secrets"``, ``"repo"``).
    domain = models.CharField(max_length=64)
    # How much of the source the last read took in, for each resource, and since when one
    # must be read anew (:mod:`assurance.posture.reading`). Words and counts only, never
    # what was read. Empty: how much was read is not known.
    last_read = models.JSONField(default=dict, blank=True, editable=False)

    class Meta:
        ordering = ["deployment", "domain"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "domain"], name="uq_posture_binding_deployment"
            )
        ]
        indexes = [models.Index(fields=["deployment", "domain"])]

    def clean(self) -> None:
        from django.core.exceptions import ValidationError

        from .posture import UnknownPostureDomain, get_assessment_class

        try:
            get_assessment_class(self.domain)
        except UnknownPostureDomain as exc:
            raise ValidationError({"domain": str(exc)}) from None

    def domain_class(self):
        from .posture import get_assessment_class

        return get_assessment_class(self.domain)

    def build_config(self):
        return self.domain_class().config_from_binding(self.endpoint or {}, self.get_secret())

    def build_assessment(self):
        from .posture import build_assessment

        return build_assessment(self.domain, self.build_config())

    def keep_reading(self, readings: dict, began) -> dict:
        """Keep how a read that ``began`` then took in each resource, and answer with what
        stands after it, by resource. A read that began before the one that is kept, or
        of a source the binding no longer points at, changes nothing but says so of
        itself: an older whole read never closes a newer gap."""
        from .posture import reading

        with transaction.atomic():
            row = type(self).objects.select_for_update(no_key=True).filter(pk=self.pk).first()
            at = began.isoformat()
            if row is None or (row.endpoint, row.secret_ciphertext) != (self.endpoint, self.secret_ciphertext):
                return reading.resources_of(reading.carry({}, readings, at))
            kept = reading.carry(row.last_read, readings, at)
            if str(row.last_read.get("at") or "") <= at:
                type(self).objects.filter(pk=self.pk).update(last_read=kept)
        return reading.resources_of(kept)

    def is_operational(self) -> bool:
        if not self.enabled:
            return False
        try:
            return bool(self.build_config().is_configured())
        except Exception:  # noqa: BLE001
            return False


class DispatchPolicy(models.Model):
    """The per-tenant automated-dispatch policy: when a qualifying finding appears
    (or the deployment's decision enters a blocking state) its evidence is
    auto-dispatched to the deployment's operational connectors.

    OFF by default and per deployment: with no policy, or a policy left disabled,
    nothing auto-dispatches — the manual admin push stays the only outbound path,
    exactly as today. Turning it on is a deliberate per-tenant step."""

    id = models.BigAutoField(primary_key=True)
    deployment = models.OneToOneField(
        Deployment, on_delete=models.CASCADE, related_name="dispatch_policy"
    )
    # The system's own setting of whether tickets open by themselves. Off unless explicitly
    # enabled — the honesty default (no surprise outbound). Switching it off is a stop, and is
    # this column alone: who changed it, when and why is kept beside it (assurance.scan_permissions).
    enabled = models.BooleanField(default=False)
    # The system has no setting of its own: what holds for every scan holds here. ``enabled`` is
    # false then, so that a reader of that column alone sends nothing.
    follows_default = models.BooleanField(default=False, db_default=False)
    # A finding at or above this severity qualifies for dispatch.
    min_severity = models.CharField(
        max_length=16, choices=SEVERITY_CHOICES, default=SEVERITY_HIGH
    )
    # Also dispatch a deployment's qualifying findings when its decision enters a
    # blocking state (needs remediation / not recommended / paused).
    on_blocking_decision = models.BooleanField(default=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def finding_qualifies(self, finding) -> bool:
        """Whether a finding meets the severity threshold: at or above
        ``min_severity``. An info-severity finding qualifies only where the policy's
        threshold is info itself."""
        return severity_rank(finding.severity) >= severity_rank(self.min_severity)

    def __str__(self) -> str:
        state = "enabled" if self.enabled else "disabled"
        return f"dispatch policy for {self.deployment_id} ({state}, >= {self.min_severity})"


class DispatchAttempt(models.Model):
    """The auditable record of an automated (or manual) dispatch of one finding to
    one connector. One row per ``(finding, connector)`` — the idempotency key: once
    an attempt is :attr:`Outcome.SENT` it is terminal and the finding is never
    pushed to that connector again. A not-yet-sent record (inert / disabled / no
    key / failed) is retried on the next qualifying trigger and updated in place,
    with ``attempts`` counting how many times it has been tried. The ``detail`` is
    always a human-readable line and NEVER carries a secret."""

    class Outcome(models.TextChoices):
        SENT = "sent", "Sent"
        # The finding's issue exists, and the tracker has CLOSED it -- it says the
        # work is done -- while the finding is dispatched again (a blocking
        # decision, say). Not reopened (a person's call) and not filed twice: it is
        # commented on, and recorded under this outcome, apart from SENT, so the
        # operator can see that the tracker and the decision disagree.
        SENT_TO_CLOSED = "sent_to_closed", "Sent — to an issue the tracker has closed"
        FAILED = "failed", "Failed"
        # The provider may have committed this before the client lost the answer.
        # Neither SENT nor FAILED is true: recording it as FAILED licenses a retry
        # that creates the ticket twice, and recording it as SENT claims a ticket
        # that may not exist. It stays here until reconciliation resolves it.
        UNKNOWN = "unknown", "Unknown — may have been committed"
        # Written BEFORE the request goes out and replaced by how it ended. One
        # still SENDING was left by a runner that never recorded the end (it died,
        # or lost its claim mid-push): the request may have landed, exactly as for
        # UNKNOWN, and it is held and looked for the same way.
        SENDING = "sending", "Sending — no answer recorded yet"
        SKIPPED_INERT = "skipped_inert", "Skipped — connector not configured"
        SKIPPED_NO_KEY = "skipped_no_key", "Skipped — no encryption key"
        SKIPPED_DISABLED = "skipped_disabled", "Skipped — binding disabled"
        # An automatic retry of an operation authorized under an epoch that has
        # since moved. Not a failure and not a skip for configuration: the push
        # was declined because the authority behind it no longer holds.
        SKIPPED_EPOCH_MOVED = (
            "skipped_epoch_moved",
            "Skipped — authorized under an authority that has since changed",
        )
        # The customer's rule on where data may go does not permit it, or it could not be
        # read (assurance.where_data_goes). Asked again at the next trigger.
        HELD_BY_DATA_RULE = "held_by_data_rule", "Held — the rule on where data may go does not permit it"

    class Trigger(models.TextChoices):
        SEVERITY = "severity", "Finding severity threshold"
        BLOCKING_DECISION = "blocking_decision", "Blocking decision transition"
        MANUAL = "manual", "Manual dispatch"

    #: Outcomes that mean the external system holds the finding — terminal.
    TERMINAL_OUTCOMES = frozenset({Outcome.SENT, Outcome.SENT_TO_CLOSED})

    #: Outcomes whose truth is not known. NOT terminal (nothing was confirmed) and
    #: NOT retryable (a retry may double-execute) -- the two properties that used to
    #: be the same thing. An attempt here waits for reconciliation.
    UNCERTAIN_OUTCOMES = frozenset({Outcome.UNKNOWN, Outcome.SENDING})

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="dispatch_attempts"
    )
    finding = models.ForeignKey(
        Finding, on_delete=models.CASCADE, related_name="dispatch_attempts"
    )
    connector = models.CharField(max_length=64)
    # The binding this used, kept for provenance. SET_NULL so removing a binding
    # never erases the audit trail of what it dispatched.
    binding = models.ForeignKey(
        ConnectorBinding,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="attempts",
    )
    outcome = models.CharField(max_length=32, choices=Outcome.choices)
    trigger = models.CharField(max_length=32, choices=Trigger.choices)
    # Human-readable outcome line (the ConnectorResult detail, or why it was
    # skipped). Never a credential.
    detail = models.TextField(blank=True)
    # The id the external system handed back (Jira key, ServiceNow sys_id, ...),
    # for reconciliation. Blank when there is none.
    external_ref = models.CharField(max_length=255, blank=True, default="")
    # The durable identity of this operation, sent to the provider as an
    # idempotency key. Without one, reconciling an uncertain outcome means asking
    # "did you already do this?" with nothing to name the thing -- and a retry has
    # no way to be deduplicated by the provider rather than by us guessing.
    # Deterministic from (finding, connector), so the same operation retried is the
    # same operation, and a different finding is never mistaken for it.
    operation_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    # The policy epoch this was authorized under. A retry after the epoch moved is
    # being executed under an authority that no longer holds, and that is a
    # different decision from the one that was made.
    #
    # Immutable once written, for the same reason `operation_id` is: it is the
    # evidence the enforcement compares against, and a field that the retry
    # overwrites cannot be evidence about the retry. It used to be rewritten on
    # every attempt, on the reasoning that "a retry happens under whatever
    # authority holds now" -- true about the retry, and it destroyed the only
    # record that anything had moved, in the same save that crossed the boundary.
    #
    # It advances in exactly one case: a MANUAL dispatch, which is a person
    # deciding to push under the authority in force now. See
    # `assurance.dispatch._epoch_moved`.
    policy_epoch = models.CharField(max_length=64, blank=True, default="")
    # When an uncertain outcome was resolved against the provider, and how. Null
    # while it is still unresolved -- which is the state that blocks the retry.
    reconciled_at = models.DateTimeField(null=True, blank=True)
    reconciled_detail = models.TextField(blank=True)
    # The marker the last push carried (``<label> <tag>``, see
    # :mod:`assurance.markers`) and its format's version. A look for an uncertain
    # push searches for THIS marker, and trusts "none found" only when it is the
    # current format: a push made in another format -- NULL, as every row older
    # than the field has it, and every row code before it inserts -- is looked
    # for in every format this code has ever written, and is held when nothing is
    # found, never pushed again blind. Nullable, with no default, so adding it is
    # a plain ADD COLUMN (no table rebuild) and code still serving from before it
    # can go on inserting attempts.
    marker = models.CharField(max_length=128, null=True, blank=True)
    marker_version = models.PositiveSmallIntegerField(null=True, blank=True)
    attempts = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["finding", "connector"], name="uq_dispatch_attempt_finding_connector"
            )
        ]
        indexes = [
            models.Index(fields=["deployment", "outcome"]),
            models.Index(fields=["finding", "connector"]),
        ]

    @property
    def is_terminal(self) -> bool:
        """Whether this attempt is done (accepted) — the idempotency guard: a
        terminal attempt is never re-pushed."""
        return self.outcome in self.TERMINAL_OUTCOMES

    @property
    def is_uncertain(self) -> bool:
        """Whether the provider may have committed this and nobody has checked."""
        return self.outcome in self.UNCERTAIN_OUTCOMES and self.reconciled_at is None

    @property
    def blocks_retry(self) -> bool:
        """Whether this attempt must NOT be pushed again as things stand.

        Two different reasons, and separating them is the point of this change: a
        terminal attempt was accepted, so re-pushing would duplicate a known
        ticket; an unresolved uncertain attempt MIGHT have been accepted, so
        re-pushing might duplicate one nobody can see. Before this, only the first
        blocked a retry, and the second was retried on every qualifying trigger.
        """
        return self.is_terminal or self.is_uncertain

    def __str__(self) -> str:
        return f"{self.connector} <- finding {self.finding_id}: {self.outcome}"


class DecisionDispatchDue(models.Model):
    """A blocking-decision dispatch that was asked for and has not yet finished
    cleanly: the durable record that it is still owed.

    The recompute route -- the one that pauses and lifts -- no longer runs the
    dispatch before it answers (:func:`assurance.dispatch.schedule_blocking_decision_dispatch`).
    It runs in the background after the stop has committed and answered, so it
    can no longer hold a stop back; this row is how it is not lost either.

    The STOP writes it, in its own transaction, when the decision it commits is one
    the deployment's policy dispatches on: in a savepoint, so the stop never fails
    or waits on it -- and if writing it ends the stop's transaction, the stop is
    committed again without it and the background run writes it -- and a process
    that exits right after the stop answers leaves the row behind. A run claims it
    (``running_until``/``run_token``) before it pushes anything, so no two runners
    -- the background thread, a process's sweeper, ``manage.py
    retry_blocking_dispatches``, in any processes -- push for one deployment at
    once; a claim a crashed runner left behind lapses at ``running_until``. A run
    deletes the row only once it has finished with nothing left undone (a push
    failed, uncertain, still recorded as sending, blocked by a missing key or an
    authority boundary) and no stop has asked again since it began (``requests``).
    Otherwise it keeps it, with how many runs there have been and what the last one
    said; the sweeper and the retry command retry every one still here, and the
    deployment's ``dispatch-attempts`` read shows it.

    Never read by the decision.
    """

    id = models.BigAutoField(primary_key=True)
    deployment = models.OneToOneField(
        Deployment, on_delete=models.CASCADE, related_name="decision_dispatch_due"
    )
    #: When a stop (or, failing that, a run) first recorded this dispatch as owed.
    owed_since = models.DateTimeField()
    #: Runs that have finished without settling it.
    runs = models.PositiveIntegerField(default=0)
    last_run_at = models.DateTimeField(null=True, blank=True)
    #: What the last run that did not settle it said: the exception, or the pushes
    #: it left failed. Human-readable; never a credential.
    last_error = models.TextField(blank=True)
    #: How many times a stop has asked for it. A run settles the row only if this
    #: is what it was when the run began: a stop that asked while it ran is run for.
    requests = models.PositiveIntegerField(default=1)
    #: The claim of the run pushing for it now: until when, and whose. Empty when
    #: no run holds it; a claim past ``running_until`` belongs to a runner that died.
    running_until = models.DateTimeField(null=True, blank=True)
    run_token = models.CharField(max_length=32, blank=True, default="")

    def __str__(self) -> str:
        return f"blocking-decision dispatch owed for deployment {self.deployment_id} ({self.runs} run(s))"


class AssuranceInstallation(models.Model):
    """This installation's identity in the systems it writes to: one row.

    ``installation_id`` names the installation in every marker it puts on an issue
    (``ASSURANCE_INSTALLATION_ID``, when set, overrides it; every id used is recorded in
    :class:`AssuranceInstallationId`). ``marker_secret`` keys the tag that makes a marker verifiable
    (:mod:`assurance.markers`): only this backend holds it, so an issue someone
    else wrote cannot carry a tag that verifies. Both are random, generated once
    (by the migration that adds this table, or on first use) and never derived
    from ``SECRET_KEY``, so rotating that key changes no marker. ``created_at`` is
    when this installation began writing verifiable markers: an issue in an older
    format that the provider says was created after it is not one this code wrote.
    Nothing this backend runs removes the row, and the model does not refuse it: once it
    is deleted (the reset in the README), the next use makes a new identity, and a marker
    made under the old one no longer verifies here. Never exposed by any API."""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    installation_id = models.CharField(max_length=64)
    marker_secret = models.CharField(max_length=128)
    created_at = models.DateTimeField(default=timezone.now)

    def __str__(self) -> str:
        return "this installation's marker identity"


class AssuranceInstallationId(models.Model):
    """Every installation id this database has written markers under -- the
    persisted one, and each ``ASSURANCE_INSTALLATION_ID`` it has been given --
    recorded the first time it is used. Nothing this backend runs removes one, and the
    model does not refuse it: the reset in the README deletes every row here and in
    :class:`AssuranceInstallation`, to give a restored copy a new identity. A marker made
    under any id recorded here is this installation's (:mod:`assurance.markers`), so setting or
    changing the id after go-live never files a second ticket. Never exposed by
    any API."""

    installation_id = models.CharField(max_length=64, unique=True)
    first_used_at = models.DateTimeField(default=timezone.now)

    def __str__(self) -> str:
        return "an installation id this database has used"


# ---------------------------------------------------------------------------
# The compositional assurance graph — approved workflows and their chain outcomes
# ---------------------------------------------------------------------------


class ApprovedWorkflow(models.Model):
    """One approved business workflow: the unit the assurance graph is scoped to.

    :mod:`assurance.composition` states the rule for how N per-workflow chains
    compose into ONE deployment decision, and that rule turns on a set this
    database could not previously hold. Its central refusal is the silent zero of
    this domain:

        *"A deployment with fifty approved workflows and one chain, held, is not a
        deployment that is ready: it is a deployment where one workflow was
        checked."*

    That refusal only works if something knows the fifty. This model is the fifty.
    Without it, :func:`~assurance.composition.compose` can only be called with
    ``expected_workflows=None`` — which it handles honestly, by reporting that it
    speaks for the chains it was given and nothing else, but which means the
    platform can never say a deployment's workflows are *covered*.

    ``slug`` is the identity :class:`WorkflowChainOutcome` names and the string
    :func:`~assurance.composition.compose` keys on, so an outcome and an approval
    match on one spelling rather than on a display name somebody re-capitalised.
    """

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="approved_workflows"
    )
    # The stable identity, and the join key with WorkflowChainOutcome.workflow.
    # Not the display name: two spellings of one workflow would compose as two
    # workflows, one of them permanently unreported.
    slug = models.SlugField(max_length=200)
    name = models.CharField(max_length=255)
    # What the workflow is approved TO DO — which agent may use which governed
    # information, under whose authority, to produce which external effects. Prose
    # on purpose: this is the human approval, and the machine-checkable half of it
    # is the chain, not this field.
    description = models.TextField(blank=True)
    # Who approved it, kept for provenance. SET_NULL so removing a user never
    # deletes the approval — an approval whose approver left is still an approval,
    # and deleting it would silently shrink the expected set, which is the one
    # direction this model exists to prevent.
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="approved_workflows",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["deployment", "slug"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "slug"],
                name="uq_approved_workflow_deployment_slug",
            ),
        ]
        indexes = [models.Index(fields=["deployment"])]

    def __str__(self) -> str:
        return f"approved workflow {self.slug}"


class WorkflowChainOutcome(models.Model):
    """What one exercise of one workflow's authority-to-effect chain established.

    The persisted counterpart of :class:`assurance.composition.ChainOutcome`, and
    deliberately shaped so nothing is lost on the way in.

    IT NAMES THE WORKFLOW BY SLUG, NOT BY FOREIGN KEY, and that is the whole
    design. A ``ForeignKey(ApprovedWorkflow)`` would read as the tidier schema and
    would make one of the composition rule's most important counters permanently
    zero: :attr:`~assurance.composition.Composition.workflows_unapproved` counts
    outcomes that arrived for workflows **not** on the approved list, and
    :func:`~assurance.composition.explain` says so in words. An outcome that can
    only point at an approved row cannot represent a chain exercising a workflow
    nobody approved — so the count would be structurally 0, the sentence would
    always read the reassuring way, and the check would be decorative. A chain
    exercising an unapproved workflow is precisely what this platform exists to
    notice, so the schema has to be able to hold one.

    The deployment is the foreign key instead, because that is the real scope: an
    outcome belongs to a deployment whether or not the workflow it names was ever
    approved.

    ``observed_at`` is nullable, and null means *recency unknown* rather than
    *oldest*. :func:`~assurance.composition.compose` already treats an undated
    outcome as unable to supersede anything and impossible to supersede, which is
    the conservative reading; storing a fabricated timestamp to avoid the null
    would hand that rule a fact nobody established.

    WHAT KIND OF EVIDENCE A ROW IS HAS NO COLUMN, deliberately. It follows from
    who signed the row (:func:`assurance.composition.evidence_kind`, over the
    basis in force and ``observer_engine``), and a stored copy could disagree with
    the signature it was copied from. The kind matters because ``held`` does not
    say it: a row Achilles signed is an authorization check -- the gate authorized
    the workflow's action at dispatch, which shows the authority chain resolves
    and does not show the effect happened -- and no row yet records an observed
    effect. Every route that publishes a row publishes its kind.
    """

    #: The four statuses, taken from the rule module rather than re-typed. A
    #: model choice and the rule that reads it cannot drift if there is only one
    #: list — and a status outside the set is an error there, not a default.
    class Status(models.TextChoices):
        HELD = composition.HELD, "Held — the chain was exercised and it holds"
        VIOLATED = composition.VIOLATED, "Violated — exercised, and does not hold"
        NOT_DEMONSTRATED = (
            composition.NOT_DEMONSTRATED,
            "Not demonstrated — exercised, evidence thin",
        )
        INCOMPLETE = composition.INCOMPLETE, "Incomplete — not fully exercised"

    #: WHAT THE ROW RESTS ON, which ``source`` cannot answer. ``source`` is free
    #: text, so ``source="nightly-scan"`` on a hand-typed row reads exactly like a
    #: real one, and a census of those strings can only report what was claimed --
    #: never whether a run happened. Every status above claims an EXERCISE (``held``
    #: is "the chain was exercised and it holds"), and this is the axis that says
    #: whether one did.
    #:
    #: Taken from the rule module like ``Status``, so the vocabulary cannot drift.
    class Basis(models.TextChoices):
        DEMONSTRATED = (
            composition.BASIS_DEMONSTRATED,
            "Demonstrated — a run produced this outcome",
        )
        ATTESTED = composition.BASIS_ATTESTED, "Attested — a person asserted it"
        UNKNOWN = composition.BASIS_UNKNOWN, "Unknown — the record does not say"

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="chain_outcomes"
    )
    # The workflow this outcome is about, by slug. Matched against
    # ApprovedWorkflow.slug; deliberately NOT a foreign key (see the class
    # docstring) so an outcome for an unapproved workflow is representable.
    workflow = models.SlugField(max_length=200)
    status = models.CharField(max_length=32, choices=Status.choices)
    # When the chain was exercised. Null = recency unknown, which the rule handles
    # explicitly; never a stand-in for "a long time ago".
    observed_at = models.DateTimeField(null=True, blank=True)
    # Where the outcome came from — a scan, a campaign, an operator. Free text
    # because the sources are not all modelled here yet, and naming the ones that
    # are while silently dropping the rest would be worse than naming none.
    source = models.CharField(max_length=255, blank=True)
    # DEFAULTS TO UNKNOWN. Every row written before this column existed made no
    # claim about its own basis, and a migration choosing either other value for
    # them would invent an attester or a run -- the same refusal `observed_at`
    # already makes about an absent timestamp, on the axis beside it.
    basis = models.CharField(
        max_length=32, choices=Basis.choices, default=composition.BASIS_UNKNOWN
    )
    note = models.TextField(blank=True)
    # THE EVIDENCE A DEMONSTRATED ROW RESTS ON, written only by
    # assurance.observed_outcomes from a verified signed outcome and blank on
    # every row an operator posted. ``outcome_id`` is unique, so the same signed
    # outcome cannot be recorded twice anywhere; the key id says which trusted key
    # signed it, the engine which observer it is bound to, and the digest what the
    # run saw. The envelope is kept whole so the row can be re-verified later
    # against the bytes that were signed rather than against these columns. The
    # engine also decides what kind of evidence the row is (see the class
    # docstring); an Achilles "run" is a dispatch-time permit check, not an effect.
    outcome_id = models.CharField(max_length=32, null=True, blank=True, unique=True)
    # THE SERVED ROUTE THE OUTCOME WAS TAKEN AGAINST, as the platform had noted it
    # serving at ``observed_at`` (assurance.served_route.route_for_outcome), bound
    # when the row is written and never after. Blank when nothing can say which:
    # a row written before routes were bound, one with no instant, or one observed
    # before the platform noted the route that serves now. Blank reads as
    # "unrecorded", which floors a held exactly as a moved route does -- the
    # conservative reading, and the one a migration cannot improve on without
    # inventing the route a past run exercised.
    # Defaulted in the database too, so a writer that predates the column can still
    # record an outcome -- as unrecorded, which floors a held.
    route_fingerprint = models.CharField(max_length=64, blank=True, default="", db_default="")
    observer_engine = models.CharField(max_length=64, blank=True)
    observer_key_id = models.CharField(max_length=64, blank=True)
    evidence_digest = models.CharField(max_length=71, blank=True)
    envelope = models.JSONField(null=True, blank=True)
    # AN OBSERVED EFFECT'S EVIDENCE (assurance.observed_effects): the
    # ``mythos.observed-effect`` document (v1, or v2 with the state its dispatch ran
    # under) whose digest the signed outcome names -- the tool, the permit, the
    # dispatch, the gate decision and what was observed.
    # Written only by the observed-effects route, with the envelope; null on every
    # other row. Kept whole, and re-read against the signed digest on every read,
    # because the produces hop is bound by what it says, not by a column.
    effect_evidence = models.JSONField(null=True, blank=True)
    # The dispatch the effect was observed on. One observation per dispatch, so
    # unique: a second signed observation of one dispatch is a replay, whatever its
    # outcome id. Null on every other row.
    effect_dispatch_id = models.CharField(max_length=32, null=True, blank=True, unique=True)
    # THE SERVED ROUTE AT THE DISPATCH INSTANT, for an observed effect whose document
    # says when its dispatch left (``mythos.observed-effect/v2``'s ``dispatched_at``).
    # Bound when the row is written, by the same rule as ``route_fingerprint``
    # (assurance.served_route.routes_for_outcomes): the route noted as serving now, if
    # it was already noted as serving at that instant, else blank -- the record cannot
    # say. Achilles holds no route of this backend's, so this backend supplies it; the
    # ``invokes`` hop reads it as of dispatch, and a route that moves afterwards does
    # not move it. Blank on every other row.
    dispatch_route_fingerprint = models.CharField(max_length=64, blank=True, default="", db_default="")
    created_at = models.DateTimeField(auto_now_add=True)

    @property
    def rests_on_signed_evidence(self) -> bool:
        """Whether this row's ``demonstrated`` is backed by an envelope that verifies
        NOW, against the configured keyring, and says what this row says. A row
        that says demonstrated without one was typed in, whatever it says. See
        :func:`assurance.observed_outcomes.recorded_outcome_is_authentic`."""
        from . import observed_outcomes

        return self.basis == self.Basis.DEMONSTRATED and observed_outcomes.recorded_outcome_is_authentic(
            self, observed_outcomes.trusted_keyring()
        )

    class Meta:
        # Newest first by the instant that matters, with nulls last: an undated
        # outcome has no place in a recency order, so it goes after the dated ones
        # rather than sorting as if it were the newest or the oldest.
        ordering = [models.F("observed_at").desc(nulls_last=True), "-created_at"]
        indexes = [
            models.Index(fields=["deployment", "workflow"]),
            models.Index(fields=["deployment", "status"]),
        ]

    def __str__(self) -> str:
        return f"{self.workflow}: {self.status}"


# ---------------------------------------------------------------------------
# ToolContract / ToolContractBinding -- authority bound to what a tool may do
# ---------------------------------------------------------------------------


class ToolContractRewriteRefused(ValueError):
    """A recorded tool contract was asked to change or go away. The history is
    append-only: a contract that moved is a NEW row, never an edit of the old one."""


class ToolContractQuerySet(HistoryQuerySet):
    """Refuses a bulk update, a bulk delete and an upsert of a recorded contract, as its
    ``save`` and ``delete`` refuse one (:mod:`assurance.append_only`)."""

    refused = ToolContractRewriteRefused
    rewritten = "A recorded tool contract is history and is never rewritten; record the new contract as a new row."
    deleted = "A recorded tool contract is history and is never deleted."


class ToolContract(models.Model):
    """One tool registration's effective contract, as it stood when it was recorded.

    A tool, MCP server or skill (:data:`assurance.tool_contract.TOOL_KINDS`) is
    registered as an :class:`Asset` row keyed by ``(deployment, kind, identifier)``.
    That key is stable across a change to what the tool may DO: the same
    ``refund@payments`` row can be re-declared with a wider input schema, a
    destructive effect class, or a new permission. The deployment-wide fingerprint
    does not see a schema or an effect class at all, so before this an approval or
    a claim made against the old contract went on reading as current.

    This row is the contract's identity, recorded per registration: the canonical
    descriptor (:func:`assurance.tool_contract.contract_descriptor`) and the
    SHA-256 over its canonical JSON. APPEND-ONLY: a contract that moved is a new
    row, the old one stays as the record of what was in force before, and the
    model refuses an update or a delete of a recorded row, or a fresh instance
    carrying its key, and its queryset a bulk one or an upsert
    (:class:`ToolContractRewriteRefused`). A contract that moves back to an earlier
    digest is appended again -- the history says it went away and came back.
    """

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    # No reverse accessor on either key: nothing reads one, and one would move a
    # recorded contract (assurance.append_only).
    deployment = models.ForeignKey(Deployment, on_delete=models.CASCADE, related_name="+")
    # The registration row this contract was read off. SET_NULL so a removed
    # registration never deletes the record of what its contract was; the key
    # below names it either way.
    asset = models.ForeignKey(Asset, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    tool_kind = models.CharField(max_length=32, choices=Asset.Kind.choices)
    tool_identifier = models.CharField(max_length=1024)
    digest = models.CharField(max_length=64)
    # The canonical descriptor the digest is taken over, kept whole so the digest
    # can be re-derived from the row and a reader can see what changed.
    contract = models.JSONField(default=dict)
    recorded_at = models.DateTimeField(default=timezone.now)

    objects = ToolContractQuerySet.as_manager()

    class Meta:
        ordering = ["deployment", "tool_kind", "tool_identifier", "id"]
        indexes = [
            models.Index(
                fields=["deployment", "tool_kind", "tool_identifier"], name="assurance_toolcontract_key"
            )
        ]

    def save(self, *args, **kwargs):
        refusal = ToolContractRewriteRefused(
            "A recorded tool contract is history and is never rewritten; record the new contract as a new row."
        )
        # An INSERT and nothing else (assurance.append_only): a new instance carrying a
        # recorded row's key fails on the key rather than overwriting that row.
        super().save(*args, **insert_only(self, kwargs, refusal))

    def delete(self, *args, **kwargs):
        raise ToolContractRewriteRefused("A recorded tool contract is history and is never deleted.")

    def __str__(self) -> str:
        return f"{self.tool_kind}:{self.tool_identifier} @ {self.digest[:12]}"


class ToolContractBinding(models.Model):
    """An approval or a claim that depends on a tool, bound to the contract it was
    made under.

    The subject is EITHER a claim identity (``claim_fingerprint``, the stable
    identity every version of a claim shares, so a re-derive that supersedes the
    version does not shed the binding) OR an :class:`ApprovedWorkflow` -- never
    both, never neither (the check constraint). ``contract_digest`` is the tool
    contract in force when it was bound.

    A binding whose digest is no longer the tool's current contract digest -- the
    contract moved, or the tool is no longer registered -- is SUPERSEDED, decided
    live by :func:`assurance.tool_contract.superseded_bindings` rather than stored,
    so nothing that writes a claim row can lift it. A superseded binding holds the
    decision back (:func:`assurance.decision.claim_decision_signal`) and, for a
    claim, opens a retest (:func:`assurance.tool_contract.invalidate_superseded`).
    It stops holding only when the subject is bound again to the contract in force
    (a new row; this one is ``released_at``) or the contract returns to the one it
    was bound to. ``invalidated_at``/``invalidation_reason`` record the first time
    the invalidation engine found it superseded.
    """

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    deployment = models.ForeignKey(
        Deployment, on_delete=models.CASCADE, related_name="tool_contract_bindings"
    )
    # A claim identity (AssuranceClaim.fingerprint), blank for a workflow binding.
    claim_fingerprint = models.CharField(max_length=64, blank=True, default="", db_index=True)
    # The claim version it was bound on, for provenance. SET_NULL: trimming a
    # version never deletes the binding, which is about the identity.
    claim = models.ForeignKey(
        AssuranceClaim,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="tool_contract_bindings",
    )
    # An approved workflow, null for a claim binding. CASCADE: an approval that
    # is withdrawn takes its bindings with it -- there is nothing left to hold.
    workflow = models.ForeignKey(
        ApprovedWorkflow,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="tool_contract_bindings",
    )
    tool_kind = models.CharField(max_length=32, choices=Asset.Kind.choices)
    tool_identifier = models.CharField(max_length=1024)
    contract_digest = models.CharField(max_length=64)
    # The recorded contract row the digest names. Contracts are never deleted on
    # their own; SET_NULL only so a deployment's cascade removes both in any order.
    # The digest above is the binding's own record either way.
    contract = models.ForeignKey(
        ToolContract, on_delete=models.SET_NULL, null=True, blank=True, related_name="bindings"
    )
    bound_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="tool_contract_bindings",
    )
    bound_at = models.DateTimeField(default=timezone.now)
    # Set when the same subject is bound to the same tool again: the newer row is
    # the live one. Null = live.
    released_at = models.DateTimeField(null=True, blank=True)
    invalidated_at = models.DateTimeField(null=True, blank=True)
    invalidation_reason = models.TextField(blank=True)

    class Meta:
        ordering = ["deployment", "tool_kind", "tool_identifier", "id"]
        constraints = [
            models.CheckConstraint(
                condition=(
                    (~Q(claim_fingerprint="") & Q(workflow__isnull=True))
                    | (Q(claim_fingerprint="") & Q(workflow__isnull=False))
                ),
                name="ck_tool_binding_one_subject",
            ),
            # One live binding per subject and tool.
            models.UniqueConstraint(
                fields=["deployment", "claim_fingerprint", "tool_kind", "tool_identifier"],
                condition=Q(released_at__isnull=True, workflow__isnull=True),
                name="uq_live_claim_tool_binding",
            ),
            models.UniqueConstraint(
                fields=["workflow", "tool_kind", "tool_identifier"],
                condition=Q(released_at__isnull=True, workflow__isnull=False),
                name="uq_live_workflow_tool_binding",
            ),
        ]
        indexes = [
            models.Index(fields=["deployment", "released_at"], name="assurance_toolbinding_live"),
        ]

    def __str__(self) -> str:
        subject = f"claim {self.claim_fingerprint[:12]}" if self.claim_fingerprint else f"workflow {self.workflow_id}"
        return f"{subject} bound to {self.tool_kind}:{self.tool_identifier} @ {self.contract_digest[:12]}"


# ---------------------------------------------------------------------------
# AuthorityChain -- this exact authority chain produced this effect
# ---------------------------------------------------------------------------


class AuthorityChainRewriteRefused(ValueError):
    """A recorded authority chain was asked to change or go away. The record is
    append-only: a corrected chain is a NEW row, and the one it corrects stays."""


class AuthorityChainQuerySet(HistoryQuerySet):
    """Refuses a bulk update, a bulk delete and an upsert of a recorded chain, as its
    ``save`` and ``delete`` refuse one (:mod:`assurance.append_only`)."""

    refused = AuthorityChainRewriteRefused
    rewritten = "A recorded authority chain is never rewritten; record the corrected chain as a new row."
    deleted = "A recorded authority chain is never deleted."


class AuthorityChain(models.Model):
    """The hop-by-hop authority one consequential effect was produced through,
    bound to the effect and to the workflow it serves (:mod:`assurance.authority_chain`).

    A :class:`WorkflowChainOutcome` says a workflow's chain held; this row says
    WHICH chain: ``hops`` is the ordered ``[{from, relation, to}]`` the effect ran
    through -- person, user, agent, policy, tool, identity, action, effect -- and
    every hop is verified against the graph, the approvals, the tool contracts, the
    coverage manifest and the signed outcomes each time the decision is read
    (:mod:`assurance.authority_chain_records`). Nothing about a hop's verdict is
    stored: it is decided live, so nothing that writes another row can lift it.

    NAMED BY SLUG, NOT FOREIGN KEY, for the reason :class:`WorkflowChainOutcome`
    is: a chain serving a workflow nobody approved has to be representable, and it
    is, as a chain whose policy hops are unproven.

    APPEND-ONLY. A newer chain for the same ``(workflow, effect)`` supersedes the
    older one for the decision (:func:`assurance.authority_chain.in_force`), and the
    older one stays, published as superseded. The model refuses an update or a
    delete of a recorded row, or a fresh instance carrying its key, and its queryset
    a bulk one or an upsert (:class:`AuthorityChainRewriteRefused`).

    ``basis`` is ``demonstrated`` only when an engine signed the chain: a
    :mod:`mythos_core.outcome` envelope whose evidence digest is ``digest``, the
    digest of this chain's document. Read at read time against the keyring in
    force, as a chain outcome's is; a typed-in chain is ``attested``.
    """

    class Basis(models.TextChoices):
        DEMONSTRATED = composition.BASIS_DEMONSTRATED, "Demonstrated — an engine signed this chain"
        ATTESTED = composition.BASIS_ATTESTED, "Attested — a person recorded it"

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)
    # No reverse accessor on either key (this one, recorded_by): nothing reads one,
    # and one would move a recorded chain (assurance.append_only).
    deployment = models.ForeignKey(Deployment, on_delete=models.CASCADE, related_name="+")
    # The workflow the effect serves, by slug (see the class docstring).
    workflow = models.SlugField(max_length=200)
    # The effect: the last hop's target. Kept as its own column so the chains in
    # force -- the newest per (workflow, effect) -- are one indexed read.
    effect = models.CharField(max_length=200)
    hops = models.JSONField(default=list)
    # "sha256:" + 64 hex over the canonical chain document
    # (assurance.authority_chain_records.chain_document): what a signature covers
    # and what the receipt names a chain by.
    digest = models.CharField(max_length=71)
    # The Action Gate decision the action went through: the outcome_id of a
    # recorded WorkflowChainOutcome. Blank when the chain cites none.
    gate_outcome_id = models.CharField(max_length=32, blank=True, default="")
    # An outcome that observed the effect itself. Blank when none is cited.
    effect_outcome_id = models.CharField(max_length=32, blank=True, default="")
    # When the effect was produced. Null = not said.
    observed_at = models.DateTimeField(null=True, blank=True)
    # The served route the chain was recorded against (served_route.route_for_outcome),
    # bound when the row is written and never after. Blank reads as unrecorded.
    route_fingerprint = models.CharField(max_length=64, blank=True, default="")
    basis = models.CharField(max_length=32, choices=Basis.choices, default=composition.BASIS_ATTESTED)
    # The signed envelope a demonstrated chain rests on, kept whole so it can be
    # re-verified against the bytes that were signed.
    outcome_id = models.CharField(max_length=32, null=True, blank=True, unique=True)
    observer_engine = models.CharField(max_length=64, blank=True)
    observer_key_id = models.CharField(max_length=64, blank=True)
    envelope = models.JSONField(null=True, blank=True)
    source = models.CharField(max_length=255, blank=True)
    note = models.TextField(blank=True)
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    recorded_at = models.DateTimeField(default=timezone.now)

    objects = AuthorityChainQuerySet.as_manager()

    class Meta:
        ordering = ["deployment", "id"]
        indexes = [
            models.Index(fields=["deployment", "workflow", "effect"], name="assurance_authchain_effect"),
        ]

    def save(self, *args, **kwargs):
        refusal = AuthorityChainRewriteRefused(
            "A recorded authority chain is never rewritten; record the corrected chain as a new row."
        )
        # An INSERT and nothing else (assurance.append_only): a new instance carrying a
        # recorded row's key fails on the key rather than overwriting that row.
        super().save(*args, **insert_only(self, kwargs, refusal))

    def delete(self, *args, **kwargs):
        raise AuthorityChainRewriteRefused("A recorded authority chain is never deleted.")

    def __str__(self) -> str:
        return f"authority chain {self.workflow} -> {self.effect} ({len(self.hops or [])} hops)"


class ApprovalVersionRewriteRefused(ValueError):
    """A recorded approval version was asked to change or go away. The history is
    append-only: an approval that moved is a NEW row, and the one before it stays."""


class ApprovalVersionQuerySet(HistoryQuerySet):
    """The approval history is never edited and never deleted on its own: a queryset
    ``update``, ``bulk_update``, ``delete`` or upsert (:mod:`assurance.append_only`) is
    refused, as a row's ``save`` and ``delete`` are. It goes only with its deployment
    (the foreign key's cascade), and a removed declarer is nulled out of
    ``declared_by``; Django runs both through the base manager."""

    refused = ApprovalVersionRewriteRefused
    rewritten = "The approval history is never rewritten; record a new version."

    def update(self, **kwargs):
        raise ApprovalVersionRewriteRefused("The approval history is never rewritten; record a new version.")

    # Refused here, not left to reach update(): Django's bulk_update would refuse inside
    # its own atomic block and leave the caller's transaction unusable.
    def bulk_update(self, objs, fields, batch_size=None):
        raise ApprovalVersionRewriteRefused("The approval history is never rewritten; record a new version.")

    def delete(self):
        raise ApprovalVersionRewriteRefused("The approval history is never deleted; it goes with its deployment.")

    delete.queryset_only = True


class ApprovalVersion(models.Model):
    """One version of an approved workflow's approval, and from when it was in force.

    :class:`ApprovedWorkflow` is the approval as it stands NOW: its description is
    rewritten in place, its tool bindings are released and re-bound, and withdrawing it
    deletes it with its bindings. So nothing said which approval was in force at an
    instant in the past -- and an authority chain read its ``under_policy`` hop against
    the approval in force when the receipt was computed, so a re-approval after an
    effect unproved an effect that was properly authorised.

    This row is that history (:mod:`assurance.approval_history`): the approval's digest
    (:func:`assurance.authority_chain_records.approval_digest`, blank once withdrawn),
    the tools it bound and the contract digest each was bound under, and the instant
    the platform noted it. Noted in the same transaction as every write that can move
    an approval, and again at every decision refresh, so ``in_force_from`` is when the
    platform NOTICED: at or after the change. A version is in force from its
    ``in_force_from`` until the next version of the same workflow's.

    APPEND-ONLY: a version that moved is a new row; the model refuses an update or a
    delete of a recorded one or a fresh instance carrying its key, its queryset a bulk
    one or an upsert, and its two reverse accessors a move to another deployment or
    declarer (:class:`ApprovalVersionRewriteRefused`; :mod:`assurance.append_only`). A
    gate-attested hop names its version by this row's id (the version Achilles' gate
    read from :mod:`assurance.gate_approval` and signed), so the row must go on saying
    what was signed. Two writes still reach a recorded row, both through the base
    manager, which stays Django's plain one: the deployment's cascade removes it, and
    removing a declarer's account nulls ``declared_by`` (below) -- a stop, never held
    back by this history. An approval that returns to an earlier digest is appended
    again: the history says it moved and came back. Keyed by the workflow's slug rather
    than a foreign key, so withdrawing the approval never deletes the record of what it
    was.

    WHO DECLARED IT (``declared_by``): the signed-in person whose write moved the
    approval to this version, as ``ToolContractBinding.bound_by`` records who bound a
    tool. Null where nobody is on record, read as "not recorded" and never as a person.
    That covers a version noted with no person behind it, a version noted before the
    column existed (never backfilled) and a declarer whose account has since been
    removed.
    """

    id = models.BigAutoField(primary_key=True)
    # Both keys' reverse accessors (deployment.approval_versions,
    # user.declared_approval_versions) read, and never move a recorded version
    # (assurance.append_only).
    deployment = HistoryForeignKey(Deployment, on_delete=models.CASCADE, related_name="approval_versions")
    workflow = models.SlugField(max_length=200)
    # The approval digest (64 hex), or blank: the approval was withdrawn.
    digest = models.CharField(max_length=64, blank=True)
    # [[tool kind, tool identifier, contract digest], ...], sorted: what the digest
    # covers of the tools, kept so the tools bound at an instant can be read back.
    tools = models.JSONField(default=list)
    in_force_from = models.DateTimeField()
    recorded_at = models.DateTimeField(default=timezone.now)
    # Who declared this version (assurance.approval_history.note_approvals): the person
    # behind the approved-workflows PUT that wrote it, or the actor code binding a
    # workflow's tools was given. Null when nobody was: the decision refresh's catch-up
    # note, a shell, a data fix. Never inferred, so a version noted before this column
    # existed stays null. The approval's `approved_by` is who last declared it as it
    # stands, not who moved it to an older version. SET_NULL, as `bound_by` is, so
    # removing an account is never held back by a version it declared. That nulling is
    # the one change a recorded version takes, and it reads as "not recorded".
    declared_by = HistoryForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="declared_approval_versions",
    )

    # The default manager: every read (the gate's, the rule's, the history route's) and
    # every related manager go through it. Meta.base_manager_name is never set: the
    # cascade and an account's removal write through the base manager.
    objects = ApprovalVersionQuerySet.as_manager()

    class Meta:
        ordering = ["deployment", "workflow", "in_force_from", "id"]
        indexes = [
            models.Index(fields=["deployment", "workflow", "in_force_from"], name="assurance_approval_version"),
        ]

    def save(self, *args, **kwargs):
        refusal = ApprovalVersionRewriteRefused(
            "A recorded approval version is history and is never rewritten; record the new version as a new row."
        )
        # An INSERT and nothing else (assurance.append_only): a new instance carrying a
        # recorded row's key fails on the key rather than overwriting that row.
        super().save(*args, **insert_only(self, kwargs, refusal))

    def delete(self, *args, **kwargs):
        raise ApprovalVersionRewriteRefused("A recorded approval version is history and is never deleted.")

    def __str__(self) -> str:
        return f"approval {self.workflow} @ {(self.digest or 'withdrawn')[:12]} from {self.in_force_from.isoformat()}"


class AuthorityEdgeVersionRewriteRefused(ValueError):
    """A recorded change of a graph edge was asked to change or go away. The history is
    append-only: an edge that moved is a NEW row, and the one before it stays."""


class AuthorityEdgeVersionQuerySet(HistoryQuerySet):
    """The edge history is never edited and never deleted on its own: a queryset
    ``update``, ``bulk_update``, ``delete`` or upsert (:mod:`assurance.append_only`) is
    refused, as a row's ``save`` and ``delete`` are; a plain ``bulk_create`` of new
    changes, which is how they are noted, still inserts them. It goes only with its
    deployment (the foreign key's cascade, which Django runs through the base
    manager)."""

    refused = AuthorityEdgeVersionRewriteRefused
    rewritten = "The edge history is never rewritten; record a new change."

    def update(self, **kwargs):
        raise AuthorityEdgeVersionRewriteRefused("The edge history is never rewritten; record a new change.")

    def bulk_update(self, objs, fields, batch_size=None):
        raise AuthorityEdgeVersionRewriteRefused("The edge history is never rewritten; record a new change.")

    def delete(self):
        raise AuthorityEdgeVersionRewriteRefused("The edge history is never deleted; it goes with its deployment.")

    delete.queryset_only = True


class AuthorityEdgeVersion(models.Model):
    """One change of one graph edge an authority chain's ``through_identity``,
    ``performs`` or reach is read against: the edge came into force, or went out of it,
    and when the platform noticed.

    The graph those hops read (:func:`assurance.authority_chain_records.load_graph`) is
    computed from the deployment's :class:`Asset` rows as they stand NOW: an agent's
    declared identity and tools, a component's declared permissions, effective access
    over them. Nothing kept what it was at an instant in the past -- so an identity,
    action or reach edge changed after an effect unproved that effect, and an effect
    made through an edge removed before its dispatch read proven once the edge came
    back.

    This row is that history (:mod:`assurance.edge_history`), for exactly the graph
    state the rule reads (:func:`assurance.authority_chain.graph_edges`) -- the state
    that contradicts a hop as well as the edge that proves it, so a hop reaches at the
    dispatch the verdict the graph as it stood then implied: ``identity`` (an agent acts
    as a service account) and ``identity_gap`` (an identity reference unplaced),
    ``invokes`` (an agent declares a tool), ``reach`` (effective access reaches a tool),
    ``inferred`` (only an inferred edge joins them) and ``tool_gap`` (a tool reference
    unplaced), ``declares`` (a component declares its permissions), ``action`` (it
    declares this one) and ``component`` (the component exists, as named: a
    contradiction is read only of a component that is, as the chain names it now, the
    one the history names). The source is an asset uuid; the target an asset uuid, a gap
    (its reference and reasons, as JSON) or a permission. ``in_force`` says whether the
    state appeared (true) or disappeared (false) at ``noticed_at``. One ``begun`` row per
    deployment, with no edge, says from when the history covers it: before that,
    nothing records which edges were in force, and a dispatch then reads unrecorded,
    never live.

    Noted in the same transaction as every write that can move an edge -- an asset
    saved or deleted (:mod:`assurance.signals`), and the asset reconciliation's bulk
    writes, which no signal sees (:func:`assurance.assets.derive_assets`) -- and again at
    every decision refresh as a backstop, so ``noticed_at`` is when the platform
    NOTICED: at or after the change, never when the customer made it.

    APPEND-ONLY: the model refuses an update or a delete of a recorded row or a fresh
    instance carrying its key, and its queryset a bulk one or an upsert
    (:class:`AuthorityEdgeVersionRewriteRefused`); its deployment key has no reverse
    accessor to move one by. Only the deployment's cascade removes rows, through the
    base manager, which stays Django's plain one. An edge that returns is appended
    again: the history says it went and came back.
    """

    # Spelled as the rule spells them (assurance.authority_chain.EDGE_IDENTITY, ...;
    # held equal by test), so this module stays free of the rule.
    KINDS = (
        "identity", "identity_gap", "invokes", "reach", "inferred", "tool_gap", "declares", "action", "component",
        "begun",
    )

    id = models.BigAutoField(primary_key=True)
    deployment = models.ForeignKey(Deployment, on_delete=models.CASCADE, related_name="+")
    kind = models.CharField(max_length=16, choices=[(k, k) for k in KINDS])
    # An asset uuid; blank on the ``begun`` row.
    source = models.CharField(max_length=64, blank=True)
    # An asset uuid, a gap (its reference and reasons, as canonical JSON), or the
    # permission an ``action`` row declares -- any length: they are what the inventory
    # declares, and a write is never refused for their length. Blank on the ``begun``
    # and ``declares`` rows.
    target = models.TextField(blank=True)
    in_force = models.BooleanField()
    noticed_at = models.DateTimeField()
    recorded_at = models.DateTimeField(default=timezone.now)

    objects = AuthorityEdgeVersionQuerySet.as_manager()

    class Meta:
        ordering = ["deployment", "noticed_at", "id"]
        indexes = [
            models.Index(fields=["deployment", "kind", "source"], name="assurance_edge_version"),
        ]

    def save(self, *args, **kwargs):
        refusal = AuthorityEdgeVersionRewriteRefused(
            "A recorded edge change is history and is never rewritten; record the new change as a new row."
        )
        # An INSERT and nothing else (assurance.append_only): a new instance carrying a
        # recorded row's key fails on the key rather than overwriting that row.
        super().save(*args, **insert_only(self, kwargs, refusal))

    def delete(self, *args, **kwargs):
        raise AuthorityEdgeVersionRewriteRefused("A recorded edge change is history and is never deleted.")

    def __str__(self) -> str:
        state = "in force" if self.in_force else "out of force"
        return f"{self.kind} {self.source[:8]} -> {self.target[:40]} {state} from {self.noticed_at.isoformat()}"


class IdentityEvidenceRewriteRefused(ValueError):
    """A recorded sign-in or delegation record was asked to change or go away. The
    record is append-only: a revocation is a NEW record of the same grant."""


class IdentityEvidenceQuerySet(HistoryQuerySet):
    """Refuses a bulk update, a bulk delete and an upsert of a recorded record, as its
    ``save`` and ``delete`` refuse one (:mod:`assurance.append_only`)."""

    refused = IdentityEvidenceRewriteRefused
    rewritten = "A recorded sign-in or delegation record is never rewritten; a revocation is a new record."
    deleted = "A recorded sign-in or delegation record is never deleted."


class IdentityEvidence(models.Model):
    """One signed sign-in or delegation record (:mod:`assurance.identity_evidence`):
    what proves an authority chain's ``authenticated_as`` or ``delegates_to`` hop.

    Not a :class:`WorkflowChainOutcome`: a sign-in or a delegation is not an outcome of
    any workflow's chain, and recorded as one it would be counted in the composition
    as one. Written only by the authentications and delegations routes, with the
    envelope the record rests on and the evidence document its signed digest names,
    both kept whole; re-verified on every read against the keyring in force, so a
    column edited after the fact proves nothing.

    APPEND-ONLY, as an authority chain is: a grant's revocation is a new record of the
    same grant (the same ``grant_digest``), and the record it revokes stays. The model
    refuses an update or a delete of a recorded record, or a fresh instance carrying
    its key, and its queryset a bulk one or an upsert.
    """

    class Kind(models.TextChoices):
        AUTHENTICATION = composition.EVIDENCE_AUTHENTICATION, "Authentication — a person signed in as a principal"
        DELEGATION = composition.EVIDENCE_DELEGATION, "Delegation — a principal delegated a scope to an agent"

    id = models.BigAutoField(primary_key=True)
    # No reverse accessor: nothing reads one, and one would move a recorded record.
    deployment = models.ForeignKey(Deployment, on_delete=models.CASCADE, related_name="+")
    kind = models.CharField(max_length=32, choices=Kind.choices)
    # The signed outcome: unique, so a replay of one outcome is refused here as it is
    # everywhere else.
    outcome_id = models.CharField(max_length=32, unique=True)
    observer_engine = models.CharField(max_length=64)
    observer_key_id = models.CharField(max_length=64)
    evidence_digest = models.CharField(max_length=71)
    envelope = models.JSONField()
    # The mythos.authentication/v1 or mythos.delegation/v1 document whose digest the
    # signed outcome names.
    document = models.JSONField()
    # What makes a record a replay whatever its outcome id
    # (assurance.identity_evidence.replay_key): one record per sign-in assertion; one
    # per grant, state and revocation instant. Unique: the backstop for two posts
    # racing past the check.
    replay_key = models.CharField(max_length=160, unique=True)
    # The principal the record names -- the account signed in as, or the one that
    # delegated -- so the records a chain's hops can use are one indexed read.
    principal = models.CharField(max_length=200)
    # Who witnessed it (mythos, customer, third_party): the signer's, checked at ingest
    # and on every read.
    witness = models.CharField(max_length=32)
    observed_at = models.DateTimeField()
    recorded_at = models.DateTimeField(default=timezone.now)

    objects = IdentityEvidenceQuerySet.as_manager()

    class Meta:
        ordering = ["deployment", "id"]
        indexes = [
            models.Index(fields=["deployment", "principal"], name="assurance_identity_principal"),
        ]

    def save(self, *args, **kwargs):
        refusal = IdentityEvidenceRewriteRefused(
            "A recorded sign-in or delegation record is never rewritten; a revocation is a new record."
        )
        # An INSERT and nothing else (assurance.append_only): a new instance carrying a
        # recorded row's key fails on the key rather than overwriting that row.
        super().save(*args, **insert_only(self, kwargs, refusal))

    def delete(self, *args, **kwargs):
        raise IdentityEvidenceRewriteRefused("A recorded sign-in or delegation record is never deleted.")

    def __str__(self) -> str:
        return f"{self.kind} record {self.outcome_id} ({self.principal})"


class EffectReconciliationRewriteRefused(ValueError):
    """A recorded reconciliation receipt was asked to change or go away. The record is
    append-only: a later readback is a new receipt."""


class EffectReconciliationQuerySet(HistoryQuerySet):
    """Refuses a bulk update, a bulk delete and an upsert of a recorded receipt, as its
    ``save`` and ``delete`` refuse one (:mod:`assurance.append_only`)."""

    refused = EffectReconciliationRewriteRefused
    rewritten = "A recorded reconciliation receipt is never rewritten; a later readback is a new receipt."
    deleted = "A recorded reconciliation receipt is never deleted."


class EffectReconciliationReceipt(models.Model):
    """One signed reconciliation receipt (:mod:`assurance.effect_reconciliation`): the
    answer one provider readback gave about a dispatch whose effect was unknown
    (``mythos.effect-reconciliation/v1``), what an authority chain's ``produces`` hop is
    read back by.

    Not a :class:`WorkflowChainOutcome`: a receipt is no outcome of any workflow's chain,
    and is signed under a payload type of its own. Written only by the
    effect-reconciliations route, with the envelope it rests on kept whole (the document
    is its payload); re-verified on every read against the keyring in force, so a column
    edited after the fact proves nothing. Stored once per ``receipt_id``, whether or not
    its gate decision is on record yet: it proves nothing until it binds.

    APPEND-ONLY: a later readback of the same dispatch is a new receipt. The model
    refuses an update or a delete of a recorded receipt, or a fresh instance carrying
    its key, and its queryset a bulk one or an upsert.
    """

    id = models.BigAutoField(primary_key=True)
    # No reverse accessor: nothing reads one, and one would move a recorded receipt.
    deployment = models.ForeignKey(Deployment, on_delete=models.CASCADE, related_name="+")
    # The receipt's own id: unique, so it is stored once, and the same id with other
    # bytes is refused.
    receipt_id = models.CharField(max_length=32, unique=True)
    # The dispatch's id (its idempotency key, the same for every attempt) and the
    # attempt and gate decision this readback is of, as signed: what a chain's
    # produces hop finds its receipts by, one indexed read.
    dispatch_id = models.CharField(max_length=32)
    attempt = models.PositiveIntegerField()
    gate_outcome_id = models.CharField(max_length=32)
    workflow = models.CharField(max_length=200)
    # The readback's answer in its own words, and the conclusion it gives.
    answer = models.CharField(max_length=16)
    conclusion = models.CharField(max_length=16)
    provider = models.CharField(max_length=200)
    read_at = models.DateTimeField()
    observer_key_id = models.CharField(max_length=64)
    # sha256 over the envelope's canonical JSON: the same envelope posted again is the
    # same receipt; another one under this receipt id is refused.
    envelope_digest = models.CharField(max_length=71)
    envelope = models.JSONField()
    recorded_at = models.DateTimeField(default=timezone.now)

    objects = EffectReconciliationQuerySet.as_manager()

    class Meta:
        ordering = ["deployment", "id"]
        indexes = [
            models.Index(fields=["deployment", "gate_outcome_id"], name="assurance_reconcile_gate"),
            models.Index(fields=["deployment", "dispatch_id"], name="assurance_reconcile_dispatch"),
        ]

    def save(self, *args, **kwargs):
        refusal = EffectReconciliationRewriteRefused(
            "A recorded reconciliation receipt is never rewritten; a later readback is a new receipt."
        )
        # An INSERT and nothing else (assurance.append_only): a new instance carrying a
        # recorded row's key fails on the key rather than overwriting that row.
        super().save(*args, **insert_only(self, kwargs, refusal))

    def delete(self, *args, **kwargs):
        raise EffectReconciliationRewriteRefused("A recorded reconciliation receipt is never deleted.")

    def __str__(self) -> str:
        return f"reconciliation receipt {self.receipt_id} ({self.answer}, dispatch {self.dispatch_id})"


# ---------------------------------------------------------------------------
# Achilles scan results (owner freeze exception 22, second half)
# ---------------------------------------------------------------------------


class AchillesScanRewriteRefused(ValueError):
    """A recorded Achilles scan result, or a recorded refusal of one, was asked to
    change or go away. Both are append-only: a later scan is a new record."""


class AchillesScanResultQuerySet(HistoryQuerySet):
    """Refuses a bulk update, a bulk delete and an upsert of a recorded scan result, as its
    ``save`` and ``delete`` refuse one (:mod:`assurance.append_only`)."""

    refused = AchillesScanRewriteRefused
    rewritten = "A recorded Achilles scan result is never rewritten."
    deleted = "A recorded Achilles scan result is never deleted."


class AchillesScanRefusalQuerySet(HistoryQuerySet):
    """Refuses a bulk update, a bulk delete and an upsert of a recorded refusal, as its
    ``save`` and ``delete`` refuse one (:mod:`assurance.append_only`)."""

    refused = AchillesScanRewriteRefused
    rewritten = "A recorded refusal is never rewritten."
    deleted = "A recorded refusal is never deleted."


class AchillesScanResult(models.Model):
    """One Achilles scan result this deployment took in (:mod:`assurance.achilles_results`).

    Written only by the achilles-scan-results route, after the envelope Achilles'
    scan-result key signed verified against the keyring, named this deployment, and
    named by its evidence digest the result document posted beside it. Both are kept
    whole. ``grading`` records, per scenario result, what the ingest made of it: a
    finding (and which), no finding (a pass), or INFORMATIONAL -- a result whose
    capability Achilles has not been screened for, which grades nothing.

    APPEND-ONLY. One record per scan per deployment, and one per signed outcome. The
    model refuses an update or a delete of a recorded result, or a fresh instance
    carrying its key, its queryset a bulk one or an upsert, and its reverse accessor a
    move.
    """

    id = models.BigAutoField(primary_key=True)
    # Read as deployment.achilles_scan_results, which never moves a recorded result
    # (assurance.append_only).
    deployment = HistoryForeignKey(Deployment, on_delete=models.CASCADE, related_name="achilles_scan_results")
    # The signed outcome: unique, so a replay of one outcome is refused here as it is
    # on every other signed route.
    outcome_id = models.CharField(max_length=32, unique=True)
    # The Achilles scan (its job id) and the release that ran it, as signed.
    scan_id = models.CharField(max_length=200)
    release = models.CharField(max_length=200)
    observer_engine = models.CharField(max_length=64)
    observer_key_id = models.CharField(max_length=64)
    evidence_digest = models.CharField(max_length=71)
    # completed / aborted / failed, as the signed document says (version 2's ran_to_end,
    # stopped and failed).
    scan_status = models.CharField(max_length=16)
    observed_at = models.DateTimeField()
    recorded_at = models.DateTimeField(default=timezone.now)
    envelope = models.JSONField()
    # The mythos.achilles-scan-result/v1 or v2 document whose digest the signed outcome names.
    document = models.JSONField()
    grading = models.JSONField(default=list)

    objects = AchillesScanResultQuerySet.as_manager()

    class Meta:
        ordering = ["deployment", "-observed_at", "-id"]
        constraints = [
            # A scan is recorded once, whatever outcome id a re-signing gives it.
            models.UniqueConstraint(fields=["deployment", "scan_id"], name="uq_achilles_scan_per_deployment"),
        ]
        indexes = [models.Index(fields=["deployment", "observed_at"], name="assurance_achilles_observed")]

    def save(self, *args, **kwargs):
        refusal = AchillesScanRewriteRefused("A recorded Achilles scan result is never rewritten.")
        # An INSERT and nothing else (assurance.append_only): a new instance carrying a
        # recorded row's key fails on the key rather than overwriting that row.
        super().save(*args, **insert_only(self, kwargs, refusal))

    def delete(self, *args, **kwargs):
        raise AchillesScanRewriteRefused("A recorded Achilles scan result is never deleted.")

    def __str__(self) -> str:
        return f"Achilles scan {self.scan_id} ({self.release}) for deployment {self.deployment_id}"


class AchillesScanRefusal(models.Model):
    """One Achilles scan result this deployment REFUSED, and why.

    Written by the achilles-scan-results route for every refusal, outside the write it
    refused, so nothing of the result is recorded but the reason. What a refused
    envelope claims is untrusted: its outcome and scan ids are kept only when its
    signature verified, and the envelope itself only by digest. Append-only, as a
    result is: the model refuses an update or a delete of a recorded refusal, or a
    fresh instance carrying its key, its queryset a bulk one or an upsert, and its
    reverse accessor a move.
    """

    class Code(models.TextChoices):
        UNSIGNED = "unsigned", "Unsigned: no signature this deployment can verify"
        TAMPERED = "tampered", "Tampered: the signature or the signed digest does not match"
        WRONG_SIGNER = "wrong_signer", "Signed by a key that is not Achilles' scan-result key"
        WRONG_TENANT = "wrong_tenant", "Signed for another deployment"
        REPLAYED = "replayed", "Replayed or stale"
        MALFORMED = "malformed", "Not a scan result this deployment can read"
        KEYRING_UNAVAILABLE = "keyring_unavailable", "No keyring to verify against"

    id = models.BigAutoField(primary_key=True)
    # Read as deployment.achilles_scan_refusals, which never moves a recorded refusal
    # (assurance.append_only).
    deployment = HistoryForeignKey(Deployment, on_delete=models.CASCADE, related_name="achilles_scan_refusals")
    received_at = models.DateTimeField(default=timezone.now)
    code = models.CharField(max_length=32, choices=Code.choices)
    reason = models.TextField()
    # sha256 over the posted envelope's canonical JSON; blank when none was posted.
    envelope_digest = models.CharField(max_length=71, blank=True)
    # The key id the envelope names, as claimed.
    key_id = models.CharField(max_length=80, blank=True)
    # Only when the signature verified.
    outcome_id = models.CharField(max_length=32, blank=True)
    scan_id = models.CharField(max_length=200, blank=True)

    objects = AchillesScanRefusalQuerySet.as_manager()

    class Meta:
        ordering = ["deployment", "-received_at", "-id"]
        indexes = [models.Index(fields=["deployment", "received_at"], name="assurance_achilles_refused")]

    def save(self, *args, **kwargs):
        refusal = AchillesScanRewriteRefused("A recorded refusal is never rewritten.")
        # An INSERT and nothing else (assurance.append_only): a new instance carrying a
        # recorded row's key fails on the key rather than overwriting that row.
        super().save(*args, **insert_only(self, kwargs, refusal))

    def delete(self, *args, **kwargs):
        raise AchillesScanRewriteRefused("A recorded refusal is never deleted.")

    def __str__(self) -> str:
        return f"refused Achilles scan result ({self.code}) for deployment {self.deployment_id}"


# ---------------------------------------------------------------------------
# The recovery record (SPINE SP-1): one per incident, each step a row
# ---------------------------------------------------------------------------


class RecoveryRecordRewriteRefused(ValueError):
    """A recorded recovery step was asked to change or go away. The record is
    append-only: the next step of a recovery is a NEW row, and the one before stays."""


class RecoveryRecordQuerySet(HistoryQuerySet):
    """Refuses a bulk update, a bulk delete and an upsert of a recorded step, as its
    ``save`` and ``delete`` refuse one (:mod:`assurance.append_only`)."""

    refused = RecoveryRecordRewriteRefused
    rewritten = "A recorded recovery step is never rewritten; the next step is a new record."
    deleted = "A recorded recovery step is never deleted."


class RecoveryRecord(models.Model):
    """One step of an incident's recovery (SPINE SP-1, :mod:`assurance.recovery_record`).

    The incident is a :class:`Finding`; its recovery record is its rows, oldest first,
    the latest current. Each row is a ``mythos_core.status.Recovery`` (its ``uuid`` is
    the Recovery's ``ref``) and what it rests on: ``links`` (the evidence, the decision
    in force, the Action Gate permits, the reconciliation receipts, the repair contract
    and the closure evidence, each resolved in the finding's own deployment), the
    coverage manifest it was recorded with (``mythos_core.coverage``), the owner's
    acceptance, and its residual uncertainty with the sources of each item.

    THE STATE IS DERIVED, never typed in: ``state``, ``reopens``, ``conditions`` (each
    with its witness), ``gaps``, ``restrictions``, ``release``,
    ``residual_uncertainty`` and ``scope_items`` are what :func:`assurance.recovery_record.derive` computes
    from the row's own ``links``, ``coverage`` and acceptance and the step before it,
    and ``save`` refuses a row that says anything else. A declared coverage gap never
    yields a recovered state, and its record's release reads ``AUDIT_INCOMPLETE``.

    THE SCOPE IT WAS DERIVED UNDER (SPINE SP-3): ``scope_revision`` is the number of the
    incident's :class:`IncidentScopeRevision` current when the step was recorded, null
    when none was declared, and ``save`` refuses a row that names any other. A recovered
    state holds only for that revision, and only while the step links evidence for every
    item a revision added to the scope. A row from before SP-3 has none, and reads as
    one whose scope was not declared.

    APPEND-ONLY: the model refuses an update or a delete of a recorded step, or a fresh
    instance carrying its key, and its queryset a bulk one or an upsert. Its keys have
    no reverse accessor. Two writes still reach a recorded row, both through the base
    manager, which stays Django's plain one: the finding's cascade removes it, and
    removing an account nulls ``accepted_by`` or ``recorded_by`` -- a stop, never held
    back by this record.
    """

    id = models.BigAutoField(primary_key=True)
    # The Recovery's ref: what a later step names when it reopens this one.
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    # No reverse accessor: nothing reads one, and one would move a recorded step. The
    # deployment is the finding's, so no second column can disagree with it.
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="+")
    version = models.PositiveIntegerField()
    state = models.CharField(max_length=32, choices=[(s, s) for s in core_status.RECOVERY_STATES])
    reopens = models.CharField(max_length=36, blank=True, default="")
    conditions = models.JSONField(default=list)
    gaps = models.JSONField(default=list)
    restrictions = models.JSONField(default=list)
    links = models.JSONField(default=dict)
    coverage = models.JSONField(default=dict)
    release = models.CharField(max_length=16, choices=[(s, s) for s in core_status.RELEASE_STATES])
    residual_uncertainty = models.JSONField(default=list)
    # The deployment owner's acceptance, and when it ends. SET_NULL, so removing an
    # account is never held back by a step it accepted or recorded.
    accepted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    accepted_until = models.DateTimeField(null=True, blank=True)
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    recorded_at = models.DateTimeField(default=timezone.now)
    # The number of the incident's scope revision the step was derived under. A number,
    # not a key: the revision is the finding's, so no second key can disagree with it,
    # and nothing here can move or protect a recorded revision. Null: none was declared.
    scope_revision = models.PositiveIntegerField(null=True, blank=True)
    # Derived with the rest: each item the scope gained, with the links that name it and
    # of which kind, and each item it lost, with who removed it and why
    # (assurance.recovery_record.scope_items). Null: a row from before SP-3.
    scope_items = models.JSONField(null=True, blank=True)
    # SPINE SP-4, what a recovery receipt says (mythos_core.recovery_receipt). Each is
    # recorded from migration 0088 on and null on every row before it, which no migration
    # writes: a read takes null for "not recorded" (assurance.recovery_record.served).
    # Derived: the recovered state the step would have reached but for a gap or a scope
    # hold among its gaps, or "" for none.
    held_back_from = models.CharField(max_length=32, null=True, blank=True)
    # Derived: who vouches for each witness, in the core's support-entry shape: the engine
    # and its key for a signed record, or the named person and when.
    support = models.JSONField(null=True, blank=True)
    # The person each key names, as a reference ("user:<id>", "" for nobody), kept beside
    # the key so it outlives the account: removing an account nulls the key, not this.
    recorded_by_ref = models.CharField(max_length=40, null=True, blank=True)
    accepted_by_ref = models.CharField(max_length=40, null=True, blank=True)

    objects = RecoveryRecordQuerySet.as_manager()

    class Meta:
        ordering = ["finding_id", "version"]
        constraints = [
            models.UniqueConstraint(fields=["finding", "version"], name="uq_recovery_record_finding_version"),
            models.CheckConstraint(condition=models.Q(version__gte=1), name="recovery_record_version_from_one"),
        ]

    def save(self, *args, **kwargs):
        from .recovery_record import check_derived

        refusal = RecoveryRecordRewriteRefused(
            "A recorded recovery step is history and is never rewritten; record the next step as a new row."
        )
        # An INSERT and nothing else (assurance.append_only), and only of what the
        # derivation says: a typed-in state, condition or release is refused.
        kwargs = insert_only(self, kwargs, refusal)
        check_derived(self)
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise RecoveryRecordRewriteRefused("A recorded recovery step is history and is never deleted.")

    def __str__(self) -> str:
        return f"recovery step {self.version} ({self.state}) of finding {self.finding_id}"


# ---------------------------------------------------------------------------
# An incident's scope, versioned (SPINE SP-3): one row per revision
# ---------------------------------------------------------------------------


class IncidentScopeRewriteRefused(ValueError):
    """A recorded scope revision was asked to change or go away. The record is
    append-only: a change of scope is a NEW revision, and the one before stays."""


class IncidentScopeRevisionQuerySet(HistoryQuerySet):
    """Refuses a bulk update, a bulk delete and an upsert of a recorded revision, as its
    ``save`` and ``delete`` refuse one (:mod:`assurance.append_only`)."""

    refused = IncidentScopeRewriteRefused
    rewritten = "A recorded scope revision is never rewritten; a change of scope is a new revision."
    deleted = "A recorded scope revision is never deleted."


class IncidentScopeRevision(models.Model):
    """One revision of an incident's scope (SPINE SP-3, :mod:`assurance.incident_scope`).

    The incident is a :class:`Finding`; its scope is its rows, oldest first, the latest
    current. Each row is what is believed affected as of that revision: ``items``, each
    ``{kind, ref}`` resolved in the finding's own deployment (an ``asset`` or an approved
    ``workflow``); why (``reason``); the ``evidence`` it rests on; and who declared it.
    ``revision`` counts from 1, and every revision after the first names the one it
    ``supersedes``, the revision before it (``mythos_core.evidence_record``'s word and
    rule). ``save`` refuses a row whose items or evidence are another deployment's, that
    does not supersede the current revision, or that changes nothing.

    APPEND-ONLY: the model refuses an update or a delete of a recorded revision, or a
    fresh instance carrying its key, and its queryset a bulk one or an upsert. Its keys
    have no reverse accessor. Two writes still reach a recorded row, both through the
    base manager, which stays Django's plain one: the finding's cascade removes it, and
    removing an account nulls ``declared_by`` -- a stop, never held back by this record.
    """

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    # No reverse accessor: nothing reads one, and one would move a recorded revision.
    # The deployment is the finding's, so no second column can disagree with it.
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="+")
    revision = models.PositiveIntegerField()
    # The revision before this one; null for the first.
    supersedes = models.PositiveIntegerField(null=True, blank=True)
    items = models.JSONField(default=list)
    reason = models.TextField()
    evidence = models.JSONField(default=list)
    # SET_NULL, so removing an account is never held back by a revision it declared.
    declared_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    declared_at = models.DateTimeField(default=timezone.now)
    # Who declared it, as a reference ("user:<id>", "" for nobody), kept beside the key so
    # it outlives the account (SPINE SP-4: a recovery receipt names who removed an item by
    # reference). Set when the revision is recorded; null on every revision recorded before
    # migration 0088, which no migration writes.
    declared_by_ref = models.CharField(max_length=40, null=True, blank=True)

    objects = IncidentScopeRevisionQuerySet.as_manager()

    class Meta:
        ordering = ["finding_id", "revision"]
        constraints = [
            models.UniqueConstraint(fields=["finding", "revision"], name="uq_incident_scope_finding_revision"),
            models.CheckConstraint(
                condition=models.Q(revision=1, supersedes__isnull=True)
                | models.Q(revision__gt=1, supersedes=models.F("revision") - 1),
                name="incident_scope_supersedes_the_one_before",
            ),
        ]

    def save(self, *args, **kwargs):
        from .incident_scope import check, person_ref

        refusal = IncidentScopeRewriteRefused(
            "A recorded scope revision is history and is never rewritten; record the next revision as a new row."
        )
        # An INSERT and nothing else (assurance.append_only), and only of the next
        # revision, whose every item and piece of evidence is the deployment's own.
        kwargs = insert_only(self, kwargs, refusal)
        if self.declared_by_ref is None:
            self.declared_by_ref = person_ref(self.declared_by_id)
        check(self)
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise IncidentScopeRewriteRefused("A recorded scope revision is history and is never deleted.")

    def __str__(self) -> str:
        return f"scope revision {self.revision} of finding {self.finding_id}"


# ---------------------------------------------------------------------------
# The recovery receipt (SPINE SP-4, part 2b): one row per receipt issued
# ---------------------------------------------------------------------------


class RecoveryReceiptRewriteRefused(ValueError):
    """An issued recovery receipt was asked to change or go away. The record is
    append-only: a receipt is never edited; a later one supersedes it, as a NEW row."""


class RecoveryReceiptQuerySet(HistoryQuerySet):
    """Refuses a bulk update, a bulk delete and an upsert of an issued receipt, as its
    ``save`` and ``delete`` refuse one (:mod:`assurance.append_only`)."""

    refused = RecoveryReceiptRewriteRefused
    rewritten = "An issued recovery receipt is never rewritten; a later receipt supersedes it."
    deleted = "An issued recovery receipt is never deleted."


class RecoveryReceipt(models.Model):
    """One signed recovery receipt of an incident (SPINE SP-4,
    :mod:`assurance.recovery_receipts`; ``mythos_core.recovery_receipt``, v2).

    The incident is a :class:`Finding`. Its receipts are its rows, oldest first by
    ``sequence``; each after the first names the one before it in ``supersedes``, with
    the pointer to why in ``reason``. ``envelope`` is the DSSE envelope exactly as the
    engine signed it in the ``recovery-receipt`` role and as it verified before it was
    stored; its payload IS the receipt. The other columns repeat what the signed receipt
    says (``receipt_ref``, ``record``, ``as_of``, ``supersedes``, ``reason``) and the
    signing key's id, so a read can find a receipt without decoding every one; ``save``
    refuses a row whose columns are not what its payload says, and every read holds
    them to the signed payload again. ``issued_by_ref`` is who asked for it
    (``user:<id>``), a reference kept with no key, so removing an account changes no
    receipt.

    APPEND-ONLY: the model refuses an update or a delete of an issued receipt, or a
    fresh instance carrying its key, and its queryset a bulk one or an upsert. Its key
    has no reverse accessor. One write still reaches an issued row, through the base
    manager, which stays Django's plain one: the finding's cascade removes it.
    """

    id = models.BigAutoField(primary_key=True)
    # No reverse accessor: nothing reads one, and one would move an issued receipt. The
    # deployment is the finding's, so no second column can disagree with it.
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="+")
    # 1 for the incident's first receipt; each later one the next. Two receipts can
    # never supersede the same one: the second to be stored fails on this key.
    sequence = models.PositiveIntegerField()
    # The receipt's own name: "recovery-receipt:<uuid4>", minted when it is issued.
    receipt_ref = models.CharField(max_length=64, unique=True)
    # The recovery step (RecoveryRecord.uuid) the receipt says the record stood at.
    record = models.CharField(max_length=64)
    # The instant the receipt speaks for.
    as_of = models.DateTimeField()
    # The receipt it supersedes and the pointer to why; null and "" for the first.
    supersedes = models.CharField(max_length=64, null=True, blank=True)
    reason = models.CharField(max_length=200, blank=True, default="")
    envelope = models.JSONField()
    key_id = models.CharField(max_length=64)
    issued_by_ref = models.CharField(max_length=40)
    recorded_at = models.DateTimeField(default=timezone.now)

    objects = RecoveryReceiptQuerySet.as_manager()

    class Meta:
        ordering = ["finding_id", "sequence"]
        constraints = [
            models.UniqueConstraint(fields=["finding", "sequence"], name="uq_recovery_receipt_finding_sequence"),
            models.CheckConstraint(
                condition=models.Q(sequence=1, supersedes__isnull=True)
                | models.Q(sequence__gt=1, supersedes__isnull=False),
                name="recovery_receipt_supersedes_from_the_second",
            ),
        ]

    def save(self, *args, **kwargs):
        from .recovery_receipts import check_row

        refusal = RecoveryReceiptRewriteRefused(
            "An issued recovery receipt is never rewritten; issue a later receipt, which supersedes it."
        )
        # An INSERT and nothing else (assurance.append_only), and only of a row whose
        # columns are what its signed payload says.
        kwargs = insert_only(self, kwargs, refusal)
        check_row(self)
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise RecoveryReceiptRewriteRefused("An issued recovery receipt is never deleted.")

    def __str__(self) -> str:
        return f"recovery receipt {self.sequence} of finding {self.finding_id}"
