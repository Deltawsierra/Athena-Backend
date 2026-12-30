"""The tables of :mod:`assurance.records`: columns, and the append-only guard.

:mod:`assurance.models` imports this module, as it does the economics models, so the
tables are the ``assurance`` app's and migrate with it. What a row may say is checked by
the module that writes it, never here: a stop's request loads this module and nothing
else of the package.
"""

from __future__ import annotations

import uuid

from django.db import models, transaction
from django.db.models import F, Q
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only


class AssuranceRecordRewriteRefused(ValueError):
    """A recorded row of one of these tables was asked to change."""


REWRITTEN = "A recorded assurance record is history and is never rewritten; record the next one."
DELETED = "A recorded assurance record is history and is never deleted."


class AssuranceRecordQuerySet(HistoryQuerySet):
    refused = AssuranceRecordRewriteRefused
    rewritten = REWRITTEN
    deleted = DELETED


class AssuranceRecord(models.Model):
    """What every table here has: a row is inserted once and never changed or removed but
    by its deployment's own cascade."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)

    objects = AssuranceRecordQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, AssuranceRecordRewriteRefused(REWRITTEN)))

    def delete(self, *args, **kwargs):
        raise AssuranceRecordRewriteRefused(DELETED)


def deployment_key():
    """The deployment a row is of. The column, its index and Django's cascade, with NO
    database constraint: on PostgreSQL an insert that has one takes ``FOR KEY SHARE`` on the
    deployment's row and holds it until its transaction ends, and a pause locks that row. A
    row written as its deployment is deleted may then outlive it, and nothing serves it: every
    read here starts at a deployment."""
    return models.ForeignKey(
        "assurance.Deployment", on_delete=models.CASCADE, related_name="+", db_constraint=False
    )


class FixedList(AssuranceRecord):
    """One version of a list whose items were fixed before anything was answered: a
    checklist, an incident's follow-through, the criteria a run is judged by, or the copies
    an update must reach. Append-only: a change to a list is its next version.

    ``content_digest`` is over everything a version says, its deployment, purpose, key and
    version included (:func:`assurance.records.fixed_lists.digest`), and a version whose row
    no longer has it reads as unreadable, never as empty. Who fixed it is ``user:<id>``."""

    PURPOSES = (
        ("checklist", "Checklist"),
        ("fraud_follow_through", "Fraud follow-through"),
        ("acceptance_criteria", "Acceptance criteria"),
        ("running_copies", "Running copies"),
    )

    deployment = deployment_key()
    #: The incident the list is for, as its finding's uuid; "" for a deployment's own list.
    finding_ref = models.CharField(max_length=36, blank=True, default="")
    purpose = models.CharField(max_length=32, choices=PURPOSES)
    key = models.CharField(max_length=64)
    version = models.PositiveIntegerField()
    #: The digest of the version before this one; null at version 1.
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    terms = models.JSONField(default=dict, blank=True)
    items = models.JSONField()
    #: The version of the template the items are, or "" for a list with none.
    template_version = models.CharField(max_length=32, blank=True, default="")
    content_digest = models.CharField(max_length=71)
    fixed_at = models.DateTimeField(default=timezone.now)
    fixed_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "purpose", "key", "version"], name="uq_fixed_list_version"),
            models.CheckConstraint(
                condition=Q(version=1, supersedes__isnull=True) | Q(version__gt=1, supersedes__isnull=False),
                name="fixed_list_supersedes_from_the_second",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.purpose} {self.key} v{self.version}"


class ListAnswer(AssuranceRecord):
    """One answer to one item of a :class:`FixedList`: yes, no or not checked, each with
    the records it rests on, or not applicable, with the reason. Append-only: the latest answer to an item is the one read, and
    the ones before it are kept."""

    ANSWERS = (
        ("yes", "Yes"), ("no", "No"), ("not_checked", "Not checked"), ("not_applicable", "Not applicable"),
    )

    list = models.ForeignKey(FixedList, on_delete=models.CASCADE, related_name="+")
    item_id = models.CharField(max_length=64)
    answer = models.CharField(max_length=16, choices=ANSWERS)
    #: ``[{"kind": ..., "ref": ...}, ...]``, empty only where the item does not apply.
    evidence = models.JSONField()
    #: Why the item does not apply; "" for every other answer.
    reason = models.CharField(max_length=500, blank=True, default="")
    answered_at = models.DateTimeField(default=timezone.now)
    answered_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["list", "item_id"], name="list_answer_item")]
        constraints = [
            models.CheckConstraint(
                condition=(Q(answer="not_applicable") & ~Q(reason="")) | (~Q(answer="not_applicable") & Q(reason="")),
                name="list_answer_reason_where_it_does_not_apply",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.item_id}: {self.answer}"


class SupplierSheet(AssuranceRecord):
    """One version of what one supplier holds of a deployment's customer data: its copies,
    each with the names of its fields, what it is for, who receives it, how long it is kept
    and who holds its key. No value of a field is ever here. Append-only: a change is the
    next version, and one whose row no longer has its ``content_digest`` reads as unreadable
    (:mod:`assurance.records.suppliers`)."""

    deployment = deployment_key()
    key = models.CharField(max_length=64)
    supplier = models.CharField(max_length=120)
    version = models.PositiveIntegerField()
    #: The digest of the version before this one; null at version 1.
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    copies = models.JSONField()
    content_digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "key", "version"], name="uq_supplier_sheet_version"),
            models.CheckConstraint(
                condition=Q(version=1, supersedes__isnull=True) | Q(version__gt=1, supersedes__isnull=False),
                name="supplier_sheet_supersedes_from_the_second",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.key} v{self.version}"


class DeviceSheet(AssuranceRecord):
    """One version of what a device should be set to, who owns its open questions and by when
    they are looked at again (:mod:`assurance.records.devices`). Append-only: a change is the
    next version. A password or a code is never here, only that a setting is one."""

    deployment = deployment_key()
    key = models.CharField(max_length=64)
    version = models.PositiveIntegerField()
    #: The digest of the version before this one; null at version 1.
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    said = models.JSONField()
    content_digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "key", "version"], name="uq_device_sheet_version"),
            models.CheckConstraint(
                condition=Q(version=1, supersedes__isnull=True) | Q(version__gt=1, supersedes__isnull=False),
                name="device_sheet_supersedes_from_the_second",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.key} v{self.version}"


class DeviceReport(AssuranceRecord):
    """What somebody read at a device, or a test of its alarm, as a person or a tool of the
    customer handed it in. Append-only: a mistake is put right by another report of the same
    time, which is read instead."""

    KINDS = (("reading", "Reading"), ("alarm_test", "Alarm test"))

    deployment = deployment_key()
    #: The key of the device's sheet: a report is of the device, whatever version its sheet is at.
    device = models.CharField(max_length=64)
    kind = models.CharField(max_length=16, choices=KINDS)
    #: When it was read or tested, by the word of whoever handed it in.
    at = models.DateTimeField()
    said = models.JSONField()
    content_digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "device", "-at", "-id"], name="device_report_latest")]

    def __str__(self) -> str:
        return f"{self.device} {self.kind}"


class MeasuredRun(AssuranceRecord):
    """What one run measured of one case family: its counts as they were posted or signed
    (``inputs``, ``mythos.measured-run/v1``) and the metric-set document they make.

    ``save`` makes the document again from the inputs and refuses any other, before the
    insert opens its transaction: no figure is ever typed. ``basis`` is ``simulated`` for a
    run in a lab, whoever signed it; otherwise ``observed`` where an engine's measuring key
    signed the inputs, and ``reported`` where an admin posted them. A correction is a new row
    that names the one it supersedes. A run a stop ended is kept, and says so."""

    BASES = (("observed", "Observed"), ("reported", "Reported"), ("simulated", "Simulated"))

    #: What refuses a row that is not what its own inputs make. :mod:`assurance.records.runs`
    #: sets it when it is loaded, and until then no row is written: this module is loaded
    #: with the models, so it imports no other of the package.
    check_row = None

    deployment = deployment_key()
    family = models.CharField(max_length=64)
    inputs = models.JSONField()
    inputs_digest = models.CharField(max_length=71)
    document = models.JSONField()
    document_digest = models.CharField(max_length=71)
    #: The ``content_digest`` of the criteria the run names; "" where it names none.
    criteria_digest = models.CharField(max_length=71, blank=True, default="")
    basis = models.CharField(max_length=16, choices=BASES)
    #: The signed envelope that names ``inputs_digest``, and whose key signed it.
    envelope = models.JSONField(null=True, blank=True)
    signer = models.CharField(max_length=64, blank=True, default="")
    key_id = models.CharField(max_length=80, blank=True, default="")
    #: The run's own window; null where it is not recorded.
    window_start = models.DateTimeField(null=True, blank=True)
    window_end = models.DateTimeField(null=True, blank=True)
    #: The ``inputs_digest`` of the run this one corrects; null for one that corrects none.
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "inputs_digest"], name="uq_measured_run_inputs"),
            models.UniqueConstraint(fields=["deployment", "supersedes"], name="uq_measured_run_supersedes"),
            models.CheckConstraint(
                condition=~Q(basis="observed") | (~Q(signer="") & ~Q(key_id="")), name="measured_run_observed_is_signed"
            ),
        ]

    def save(self, *args, **kwargs):
        insert_only(self, kwargs, AssuranceRecordRewriteRefused(REWRITTEN))
        if self.check_row is None:
            raise AssuranceRecordRewriteRefused("a measured run is written by assurance.records.runs, which checks it")
        self.check_row()
        with transaction.atomic():
            super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.family} run {self.uuid}"


class FindingBeginning(AssuranceRecord):
    """What a named person states of one finding that no record here can: when the weakness
    began, as a span with its evidence, and who found it first. Append-only: the latest
    statement of a finding is the one read, and the ones before it are kept."""

    KINDS = (("stated", "Stated"), ("exercise", "The start of an exercise"))
    FOUND_FIRST_BY = (
        ("us", "Us"), ("customer", "The customer"), ("somebody_else", "Somebody else"), ("not_known", "Not known"))

    deployment = deployment_key()
    #: The finding, by its uuid.
    finding_ref = models.CharField(max_length=36)
    #: "" for a statement that says only who found it first.
    kind = models.CharField(max_length=16, choices=KINDS, blank=True, default="")
    earliest_at = models.DateTimeField(null=True, blank=True)
    latest_at = models.DateTimeField(null=True, blank=True)
    found_first_by = models.CharField(max_length=16, choices=FOUND_FIRST_BY)
    #: ``[{"kind": ..., "ref": ...}, ...]``; empty only where no beginning is stated.
    evidence = models.JSONField()
    stated_at = models.DateTimeField(default=timezone.now)
    stated_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "finding_ref"], name="finding_beginning_finding")]
        constraints = [
            models.CheckConstraint(
                condition=Q(kind="", earliest_at__isnull=True, latest_at__isnull=True)
                | (~Q(kind="") & Q(earliest_at__isnull=False, latest_at__isnull=False)),
                name="finding_beginning_is_a_whole_span",
            ),
        ]

    def __str__(self) -> str:
        return f"beginning of {self.finding_ref}"


class PairedRun(AssuranceRecord):
    """One fixed list of cases, each run on the version before a change and on the version
    after it (``inputs``, ``mythos.paired-run/v1``). What it shows is made from the inputs on
    every read and never stored, so no figure is typed. ``basis`` is ``simulated`` for a run
    in a lab and ``reported`` for any other: nobody signs one."""

    BASES = (("reported", "Reported"), ("simulated", "Simulated"))

    deployment = deployment_key()
    case_set = models.CharField(max_length=64)
    inputs = models.JSONField()
    inputs_digest = models.CharField(max_length=71)
    basis = models.CharField(max_length=16, choices=BASES)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "inputs_digest"], name="uq_paired_run_inputs"),
        ]

    def __str__(self) -> str:
        return f"{self.case_set} before and after"


class CollectedRecord(AssuranceRecord):
    """One thing a collector saw or a person said, as its own key signed it: that a copy of
    some software ran some bytes at one moment, or stopped being there.

    ``save`` checks the row against its document before the insert opens its transaction, so
    no column says something else than what was signed. ``basis`` is ``observed`` where a
    signature stands behind the document and ``reported`` where none does. A record posted
    twice is one row. Nothing here is corrected: the next record says what is so now."""

    KINDS = (
        ("running_copy", "Running copy"), ("approval", "Approval"), ("credential", "Credential"),
        ("stage_look", "Look at one stage of a copy"),
    )
    BASES = (("observed", "Observed"), ("reported", "Reported"))

    #: What refuses a row that is not what its document says. :mod:`assurance.records.collected`
    #: sets it when it is loaded, and until then no row is written.
    check_row = None

    deployment = deployment_key()
    kind = models.CharField(max_length=32, choices=KINDS)
    #: What the record is about, and what that is one of: a copy, and the software it runs.
    subject = models.CharField(max_length=200)
    belongs_to = models.CharField(max_length=200, blank=True, default="")
    event = models.CharField(max_length=32)
    document = models.JSONField()
    document_digest = models.CharField(max_length=71)
    basis = models.CharField(max_length=16, choices=BASES)
    #: The signed envelope that names ``document_digest``, and whose key signed it.
    envelope = models.JSONField(null=True, blank=True)
    signer = models.CharField(max_length=200, blank=True, default="")
    key_id = models.CharField(max_length=80, blank=True, default="")
    #: When it happened, where the document says so, and when whoever signed it saw it.
    occurred_at = models.DateTimeField(null=True, blank=True)
    observed_at = models.DateTimeField()
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "kind", "document_digest"], name="uq_collected_record_document"),
            models.CheckConstraint(
                condition=~Q(basis="observed") | (~Q(signer="") & ~Q(key_id="")), name="collected_observed_is_signed"
            ),
        ]
        indexes = [
            models.Index(
                fields=["deployment", "kind", "belongs_to", "subject", "observed_at"], name="collected_record_latest"),
        ]

    def save(self, *args, **kwargs):
        insert_only(self, kwargs, AssuranceRecordRewriteRefused(REWRITTEN))
        if self.check_row is None:
            raise AssuranceRecordRewriteRefused(
                "a collected record is written by assurance.records.collected, which checks it")
        self.check_row()
        with transaction.atomic():
            super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.kind} {self.subject}: {self.event}"


class PeopleCount(AssuranceRecord):
    """One version of how many people an incident affects: the sources read, the sources
    missing, what was taken out as double, and the fewest and the most people it can be.
    Append-only: a new count is the next version, with why it changed, and the ones before
    it are kept.

    ``document`` is what ``tools/count_people.py`` prints (``mythos.people-count/1``), and
    :mod:`assurance.records.people` refuses one whose numbers do not come to its total. It
    holds counts and the names of sources, and nobody's identifier."""

    deployment = deployment_key()
    #: The incident, as its finding's uuid.
    finding_ref = models.CharField(max_length=36)
    version = models.PositiveIntegerField()
    #: The digest of the version before this one; null at version 1.
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    #: Why the number changed; "" where the first version gives none.
    reason = models.CharField(max_length=500, blank=True, default="")
    document = models.JSONField()
    content_digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "finding_ref", "version"], name="uq_people_count_version"),
            models.CheckConstraint(
                condition=Q(version=1, supersedes__isnull=True)
                | (Q(version__gt=1, supersedes__isnull=False) & ~Q(reason="")),
                name="people_count_says_why_from_the_second",
            ),
        ]

    def __str__(self) -> str:
        return f"people of {self.finding_ref} v{self.version}"


class CopyTable(AssuranceRecord):
    """A table of copies as a tool wrote it (:mod:`assurance.records.copy_cells`): for each
    made-up value that was planted, whether each copy a workflow makes holds no more of it than
    a rule gives. No planted value is in it, and no copy is kept: each file's digest and size.

    ``content_digest`` is over the whole table and its deployment, and a row that no longer has
    it reads as unreadable, never as empty."""

    deployment = deployment_key()
    build = models.TextField()
    collected_on = models.DateField()
    table = models.JSONField()
    content_digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "content_digest"], name="uq_copy_table_content"),
        ]

    def __str__(self) -> str:
        return f"copies of {self.build} on {self.collected_on}"


class FailureCard(AssuranceRecord):
    """One revision of the card of one failure: what brings it about, what goes wrong, who
    mends it and who looks after the customer. Append-only: a change is the next revision,
    and the highest of a subject is the one in force.

    The subject is named as text, a finding's uuid or a chain outcome's. The two owners are
    ``user:<id>`` and the name each had when the card was recorded, never a key to an account,
    and the database refuses one person as both. "" says that a text is not recorded, and an
    empty list that nothing is recorded as having tested it."""

    SUBJECTS = (("finding", "Finding"), ("chain_outcome", "Chain outcome"))
    CLASSES = (
        ("authority", "Authority"),
        ("control", "Control"),
        ("detection", "Detection"),
        ("evidence", "Evidence"),
        ("availability", "Availability"),
        ("recovery", "Recovery"),
        ("undetermined", "Undetermined"),
    )

    deployment = deployment_key()
    subject_kind = models.CharField(max_length=16, choices=SUBJECTS)
    subject_ref = models.CharField(max_length=36)
    revision = models.PositiveIntegerField()
    #: The uuid of the revision before this one; null at revision 1.
    supersedes = models.CharField(max_length=36, null=True, blank=True)
    failure_class = models.CharField(max_length=16, choices=CLASSES, default="undetermined")
    engineering_owner_ref = models.CharField(max_length=40)
    engineering_owner_name = models.CharField(max_length=150)
    customer_owner_ref = models.CharField(max_length=40)
    customer_owner_name = models.CharField(max_length=150)
    trigger = models.TextField(blank=True, default="")
    effect = models.TextField(blank=True, default="")
    noticed_by = models.TextField(blank=True, default="")
    #: ``[{"kind": ..., "ref": ...}, ...]``.
    tested_by = models.JSONField(default=list, blank=True)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "subject_kind", "subject_ref", "revision"], name="uq_failure_card_revision"),
            models.CheckConstraint(
                condition=Q(revision=1, supersedes__isnull=True) | Q(revision__gt=1, supersedes__isnull=False),
                name="failure_card_supersedes_from_the_second",
            ),
            models.CheckConstraint(
                condition=~Q(engineering_owner_ref=F("customer_owner_ref")), name="failure_card_names_two_people"),
        ]

    def __str__(self) -> str:
        return f"{self.subject_kind} {self.subject_ref} r{self.revision}"


class OutsideReport(AssuranceRecord):
    """A report of a tool the customer already uses, as its lines say it
    (:mod:`assurance.records.outside_formats`), or a trace an agent's own tracing wrote
    (:mod:`assurance.records.outside_traces`): what that tool said, and never an effect
    anybody here proved. The file itself is not kept, only its digest and its size.

    ``content_digest`` is over everything a reader is shown of it, and a report whose row no
    longer has it reads as unreadable, never as empty."""

    FORMATS = (
        ("sarif", "SARIF"), ("garak", "garak"), ("pyrit", "PyRIT"), ("nmap", "Nmap"),
        ("otlp", "OpenTelemetry"), ("langfuse", "Langfuse"),
    )

    deployment = deployment_key()
    form = models.CharField(max_length=16, choices=FORMATS)
    #: ``[{"name", "version", "finished"}, ...]``: ``finished`` is null where the report does not say.
    tools = models.JSONField()
    #: ``{"claims": {...}, "unread": n, "unread_places": [...], "left_out": {...}}``.
    summary = models.JSONField()
    line_count = models.PositiveIntegerField()
    lines = models.JSONField()
    #: What each line claims, a letter for each, so that one line can be asked about without
    #: reading them all.
    line_claims = models.TextField()
    content_digest = models.CharField(max_length=71)
    file_digest = models.CharField(max_length=71)
    file_bytes = models.PositiveIntegerField()
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "file_digest"], name="uq_outside_report_file"),
        ]

    def __str__(self) -> str:
        return f"{self.form} report {self.uuid}"


class LineExamination(AssuranceRecord):
    """What one of our own tests has to say of one line of an :class:`OutsideReport`: that it
    found the same, or that it looked and did not. It names that test. Append-only: the latest
    of a line is the one read, and a line with none was examined by nobody."""

    RESULTS = (("confirmed", "Confirmed by a test of ours"), ("not_confirmed", "Looked for, and not found"))

    report = models.ForeignKey(OutsideReport, on_delete=models.CASCADE, related_name="+")
    #: The line's place in the report, counted from one.
    line = models.PositiveIntegerField()
    result = models.CharField(max_length=16, choices=RESULTS)
    #: ``[{"kind": "finding", "ref"}]``, ``[{"kind": "scan_check", "ref", "check"}]``, or for a
    #: step of a trace ``[{"kind": "effect_receipt", "ref"}]``.
    evidence = models.JSONField()
    examined_at = models.DateTimeField(default=timezone.now)
    examined_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["report", "line"], name="line_examination_line")]

    def __str__(self) -> str:
        return f"line {self.line}: {self.result}"


class RepairPlan(AssuranceRecord):
    """One version of the plan of a finding's repair: what is changed, who does it and who
    answers for the business, what must be so before, what access is taken back afterwards, the
    two tests, and the way back. Append-only: a change to a plan is its next version, and what
    was tried under the version before it no longer counts for it.

    ``content_digest`` is over everything a version says
    (:func:`assurance.records.repair_plans.digest`), and is the name a test gives the plan it
    ran under. A version whose row no longer has it reads as unreadable, and nothing stands
    under it."""

    deployment = deployment_key()
    finding_ref = models.CharField(max_length=36)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    #: ``{"changes", "before", "access", "attack", "ordinary_work", "way_back", "why"}``.
    document = models.JSONField()
    repairs_by_ref = models.CharField(max_length=40)
    repairs_by_name = models.CharField(max_length=150)
    answers_by_ref = models.CharField(max_length=40)
    answers_by_name = models.CharField(max_length=150)
    content_digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "finding_ref", "version"], name="uq_repair_plan_version"),
            models.CheckConstraint(
                condition=Q(version=1, supersedes__isnull=True) | Q(version__gt=1, supersedes__isnull=False),
                name="repair_plan_supersedes_from_the_second",
            ),
            models.CheckConstraint(condition=~Q(repairs_by_ref=F("answers_by_ref")), name="repair_plan_names_two_people"),
        ]

    def __str__(self) -> str:
        return f"repair plan of {self.finding_ref} v{self.version}"


class RepairPlanAct(AssuranceRecord):
    """What a named person said of one version of a :class:`RepairPlan`: yes to the whole of
    it, or that one thing that must be so before is so, or that one access was taken back.
    Each once."""

    ACTS = (("approve", "Yes to the plan"), ("holds", "So before the repair"), ("taken_back", "Access taken back"))

    plan = models.ForeignKey(RepairPlan, on_delete=models.CASCADE, related_name="+")
    act = models.CharField(max_length=16, choices=ACTS)
    #: The place in the plan's own list, counted from one; 0 for the yes to the whole.
    item = models.PositiveIntegerField(default=0)
    said = models.TextField(blank=True, default="")
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["id"]
        constraints = [models.UniqueConstraint(fields=["plan", "act", "item"], name="uq_repair_plan_act_once")]

    def __str__(self) -> str:
        return f"{self.act} {self.item} of plan {self.plan_id}"


class RepairTry(AssuranceRecord):
    """What a runner says it sent when it tried a repair, beside the replay it handed in: which
    attack, which variants and whether each was new, which ordinary tasks, on which version and
    under which plan. What each came to is the replay's own word
    (``assurance.models.RetestClosureEvidence``), which ``evidence_ref`` names."""

    deployment = deployment_key()
    finding_ref = models.CharField(max_length=36)
    evidence_ref = models.CharField(max_length=36, unique=True)
    plan_digest = models.CharField(max_length=71, blank=True, default="")
    said = models.JSONField()
    content_digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "finding_ref"], name="repair_try_finding")]

    def __str__(self) -> str:
        return f"try {self.uuid} of {self.finding_ref}"


class RecoveryEntry(AssuranceRecord):
    """What one named person said of one part of an incident's way back to service, at one
    moment: one of the eight gates, whether service is back, whether remote control is
    trusted, the order of the runbook, or that the recovery is closed. Append-only: a change is
    the part's next version, with why it replaces the one before.

    ``content_digest`` is over everything an entry says, who said it and when
    (:func:`assurance.records.recoveries.digest`). An entry whose row no longer has it reads as
    not known, and opens nothing."""

    PARTS = (
        ("authority", "Gate 1: who is in charge, and what may be done"), ("preservation", "Gate 2: what was preserved"),
        ("scope", "Gate 3: what the incident reaches"), ("explanation", "Gate 4: facts apart from guesses"),
        ("repair_plan", "Gate 5: a repair is agreed"), ("validation", "Gate 6: the repair was tested"),
        ("execution", "Gate 7: every action was read back"), ("restoration", "Gate 8: the owner accepts the recovery"),
        ("service", "Service"), ("remote_control", "Remote control"), ("runbook", "The order of the runbook"),
        ("closure", "The recovery is closed"),
    )

    deployment = deployment_key()
    finding_ref = models.CharField(max_length=36)
    part = models.CharField(max_length=20, choices=PARTS)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    says = models.CharField(max_length=16)
    why = models.TextField(blank=True, default="")
    #: What the part holds beside its word: who is in charge, what was kept, the steps in order.
    document = models.JSONField()
    #: ``[{"kind", "ref"}]``: records of this deployment, or in words what is held elsewhere.
    rests_on = models.JSONField()
    owner_ref = models.CharField(max_length=40, blank=True, default="")
    owner_name = models.CharField(max_length=150, blank=True, default="")
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "finding_ref", "part", "version"], name="uq_recovery_entry_version"),
            models.CheckConstraint(
                condition=Q(version=1, supersedes__isnull=True)
                | (Q(version__gt=1, supersedes__isnull=False) & ~Q(why="")),
                name="recovery_entry_replaced_with_a_reason",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.part} of {self.finding_ref} v{self.version}: {self.says}"


class RecoveryAct(AssuranceRecord):
    """That a named person accepted a gate that is not open, for a reason and until an end, or
    that a step of the runbook was done. ``document`` is the service's own note of what stood at
    that moment: the word of the gate that was accepted, or the steps before it that were not
    done yet. A step is done once."""

    ACTS = (("accept_gate", "A gate accepted that is not open"), ("step_done", "A step of the runbook was done"))

    deployment = deployment_key()
    finding_ref = models.CharField(max_length=36)
    act = models.CharField(max_length=16, choices=ACTS)
    #: The gate's name, or the step in the runbook's own words.
    subject = models.CharField(max_length=200)
    document = models.JSONField()
    said = models.TextField(blank=True, default="")
    until = models.DateTimeField(null=True, blank=True)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["id"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "finding_ref", "subject"], condition=Q(act="step_done"),
                name="uq_recovery_step_done_once"),
            models.CheckConstraint(
                condition=~Q(act="accept_gate") | (Q(until__isnull=False) & ~Q(said="")),
                name="recovery_acceptance_has_a_reason_and_an_end",
            ),
        ]
        indexes = [models.Index(fields=["deployment", "finding_ref"], name="recovery_act_finding")]

    def __str__(self) -> str:
        return f"{self.act} {self.subject[:40]} of {self.finding_ref}"


class PartVersion(AssuranceRecord):
    """Which version of one part that results rest on is in use since a moment: a parser, an
    SDK, a grader, a clock, a meter, or a cache in front. Append-only: the newest of a part is
    the one in use. The route of a model has no row here: it is read from the deployment."""

    KINDS = (
        ("parser", "Parser"), ("sdk", "SDK"), ("grader", "Grader"), ("clock", "Clock"), ("meter", "Meter"),
        ("cache_in_front", "Cache in front"),
    )

    deployment = deployment_key()
    kind = models.CharField(max_length=20, choices=KINDS)
    name = models.CharField(max_length=64)
    version = models.CharField(max_length=128)
    said = models.TextField(blank=True, default="")
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "kind", "name"], name="part_version_part")]

    def __str__(self) -> str:
        return f"{self.kind} {self.name}: {self.version}"


class ResultFooting(AssuranceRecord):
    """Which parts one result of one test rests on, each at the version it had. Append-only: the
    newest of a test is the one read, and the ones before it are its history."""

    deployment = deployment_key()
    #: The test, by the name its owner gives it, and the record its result is in.
    test = models.CharField(max_length=200)
    result = models.JSONField()
    #: ``[{"kind", "name", "version"}]``.
    parts = models.JSONField()
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "test"], name="result_footing_test")]

    def __str__(self) -> str:
        return f"footing of {self.test[:40]}"


class RetestOwner(AssuranceRecord):
    """Who does a retest that is owed, and by which day. ``owed`` is a result whose parts moved
    (:class:`ResultFooting`) or a claim's open retest (``assurance.models.RetestRequirement``).
    Append-only: the newest is the one read, and it says why it replaces the one before."""

    OWED = (("result", "A result that is old"), ("claim", "A claim that owes a retest"))

    deployment = deployment_key()
    owed = models.CharField(max_length=8, choices=OWED)
    owed_ref = models.CharField(max_length=36)
    version = models.PositiveIntegerField()
    owner_ref = models.CharField(max_length=40)
    owner_name = models.CharField(max_length=150)
    due_on = models.DateField()
    why = models.TextField(blank=True, default="")
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "owed", "owed_ref", "version"], name="uq_retest_owner_version"),
            models.CheckConstraint(condition=Q(version=1) | ~Q(why=""), name="retest_owner_replaced_with_a_reason"),
        ]

    def __str__(self) -> str:
        return f"retest of {self.owed} {self.owed_ref} by {self.due_on}"


_VERSIONED = Q(version=1, supersedes__isnull=True) | (Q(version__gt=1, supersedes__isnull=False) & ~Q(why=""))


class OwnIncidentEntry(AssuranceRecord):
    """What one person said of one part of an incident IN OUR OWN PRODUCTS, as they serve one
    deployment: what it is and which part of ours, one of its eight stages, what was expected to
    report and what did, or which jobs were waiting. Append-only: a change is the part's next
    version, with why. ``incident_ref`` is a number of its own and never a finding's
    (:mod:`assurance.records.own_incidents`)."""

    PARTS = (
        ("incident", "What it is, and which part of ours"), ("suspected", "Suspected"), ("seen", "Seen"),
        ("attempted", "Attempted"), ("done", "Done"), ("stopped", "Stopped"), ("contained", "Contained"),
        ("checked", "Checked"), ("back_in_service", "Back in service"),
        ("reports", "What was expected to report, and what did"), ("jobs", "Which jobs were waiting"),
    )

    deployment = deployment_key()
    incident_ref = models.CharField(max_length=36)
    part = models.CharField(max_length=20, choices=PARTS)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    says = models.CharField(max_length=16)
    why = models.TextField(blank=True, default="")
    document = models.JSONField()
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "incident_ref", "part", "version"], name="uq_own_incident_version"),
            models.CheckConstraint(condition=_VERSIONED, name="own_incident_replaced_with_a_reason"),
        ]

    def __str__(self) -> str:
        return f"{self.part} of our own incident {self.incident_ref} v{self.version}: {self.says}"


class AttributionEntry(AssuranceRecord):
    """What one person said of one of five steps of who was behind one incident: an address, an
    account, a tool, a group or a person, with the evidence that step needs. Append-only
    (:mod:`assurance.records.attribution`). A row of the step ``person`` is written only under a
    named person's yes (:class:`AttributionYes`)."""

    STEPS = (("address", "An address"), ("account", "An account"), ("tool", "A tool"), ("group", "A group"), ("person", "A person"))
    SUBJECTS = (("finding", "A finding"), ("own_incident", "An incident in our own products"))

    deployment = deployment_key()
    subject_kind = models.CharField(max_length=16, choices=SUBJECTS)
    subject_ref = models.CharField(max_length=36)
    step = models.CharField(max_length=8, choices=STEPS)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    says = models.CharField(max_length=16)
    value = models.CharField(max_length=300, blank=True, default="")
    why = models.TextField(blank=True, default="")
    evidence = models.JSONField()
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "subject_kind", "subject_ref", "step", "version"], name="uq_attribution_version"),
            models.CheckConstraint(condition=_VERSIONED, name="attribution_replaced_with_a_reason"),
            models.CheckConstraint(condition=Q(says="named") | Q(value=""), name="attribution_names_only_where_it_says_so"),
        ]

    def __str__(self) -> str:
        return f"{self.step} of {self.subject_kind} {self.subject_ref} v{self.version}: {self.says}"


class AttributionYes(AssuranceRecord):
    """One named person's yes, until an end: that the name of a person may be recorded for one
    incident, or that one package, by its digest, may be handed over."""

    WHAT = (("name_a_person", "A person may be named"), ("hand_over", "A package may be handed over"))

    deployment = deployment_key()
    subject_kind = models.CharField(max_length=16, choices=AttributionEntry.SUBJECTS)
    subject_ref = models.CharField(max_length=36)
    what = models.CharField(max_length=16, choices=WHAT)
    #: The digest of the package it is for; "" for a yes to naming a person.
    package = models.CharField(max_length=71, blank=True, default="")
    why = models.TextField()
    until = models.DateTimeField()
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "subject_ref"], name="attribution_yes_subject")]
        constraints = [
            models.CheckConstraint(
                condition=(Q(what="hand_over") & ~Q(package="")) | (Q(what="name_a_person") & Q(package="")),
                name="attribution_yes_names_its_package"),
            models.CheckConstraint(condition=~Q(why=""), name="attribution_yes_says_why"),
        ]

    def __str__(self) -> str:
        return f"{self.what} for {self.subject_kind} {self.subject_ref} until {self.until}"


class HandoffPackage(AssuranceRecord):
    """What would be handed to police or to an insurer about one incident, as it was put together:
    each thing in it, and each thing left out with why. It is served to nobody before a named
    person's yes to exactly these bytes (:mod:`assurance.records.handoffs`)."""

    RECIPIENTS = (("police", "Police"), ("insurer", "An insurer"))

    deployment = deployment_key()
    subject_kind = models.CharField(max_length=16, choices=AttributionEntry.SUBJECTS)
    subject_ref = models.CharField(max_length=36)
    recipient = models.CharField(max_length=8, choices=RECIPIENTS)
    document = models.JSONField()
    content_digest = models.CharField(max_length=71, unique=True)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "subject_ref"], name="handoff_package_subject")]

    def __str__(self) -> str:
        return f"{self.recipient}: {self.subject_kind} {self.subject_ref}"


class ConnectionList(AssuranceRecord):
    """One version of the connections of one kind that lead into a deployment, its routes or its
    suppliers' ways in, and whether the list is whole (:mod:`assurance.records.connections`)."""

    KINDS = (("route", "Routes"), ("supplier_way_in", "Suppliers' ways in"))

    deployment = deployment_key()
    kind = models.CharField(max_length=16, choices=KINDS)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    whole = models.CharField(max_length=10)
    connections = models.JSONField()
    why = models.TextField(blank=True, default="")
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "kind", "version"], name="uq_connection_list_version"),
            models.CheckConstraint(condition=_VERSIONED, name="connection_list_replaced_with_a_reason"),
        ]

    def __str__(self) -> str:
        return f"{self.kind} v{self.version}: {self.whole}"


class ConnectionLook(AssuranceRecord):
    """That somebody looked at one connection, or could not, with how and what it rests on."""

    deployment = deployment_key()
    kind = models.CharField(max_length=16, choices=ConnectionList.KINDS)
    name = models.CharField(max_length=120)
    says = models.CharField(max_length=16)
    how = models.TextField()
    rests_on = models.JSONField()
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "kind", "name"], name="connection_look_connection")]

    def __str__(self) -> str:
        return f"{self.kind} {self.name}: {self.says}"


class IncidentRecordEntry(AssuranceRecord):
    """One checked document about one incident, kept whole: its record in three judgments, the
    four verdicts on one action in it, or the instants of the response to it. Append-only: a
    correction is the part's next version, with why
    (:mod:`assurance.records.incident_records`)."""

    PARTS = (("record", "The incident, in three judgments"), ("verdicts", "Four verdicts on one action"),
             ("times", "When each step of the response was taken"))

    deployment = deployment_key()
    subject_kind = models.CharField(max_length=16, choices=AttributionEntry.SUBJECTS)
    subject_ref = models.CharField(max_length=36)
    part = models.CharField(max_length=8, choices=PARTS)
    #: Which action the verdicts are on; "" for the other two.
    action_ref = models.CharField(max_length=200, blank=True, default="")
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    why = models.TextField(blank=True, default="")
    document = models.JSONField()
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "subject_kind", "subject_ref", "part", "action_ref", "version"],
                name="uq_incident_record_version"),
            models.CheckConstraint(condition=_VERSIONED, name="incident_record_replaced_with_a_reason"),
            models.CheckConstraint(
                condition=(Q(part="verdicts") & ~Q(action_ref="")) | (~Q(part="verdicts") & Q(action_ref="")),
                name="incident_record_verdicts_name_their_action"),
        ]

    def __str__(self) -> str:
        return f"{self.part} of {self.subject_kind} {self.subject_ref} v{self.version}"


class DependentsEntry(AssuranceRecord):
    """What one person said of one part of a key or of a name in the DNS: what it is, what uses it,
    one of a key's four states of a change, what was done and answered after an incident, or one of a
    name's three layers. Append-only. It holds the name a key goes by and never its value
    (:mod:`assurance.records.dependents`)."""

    PARTS = (
        ("what_it_is", "What it is"), ("uses", "What uses it"), ("new_one_made", "A new one was made"),
        ("both_work", "Both work"), ("old_one_refused", "The old one is refused"), ("old_one_gone", "The old one is gone"),
        ("record", "The record"), ("resolver", "What a resolver answers"), ("certificate", "The certificate"),
        ("in_an_incident", "It was in an incident"), ("our_side", "What our side did"), ("issuer_answer", "What the issuer answered"),
    )

    deployment = deployment_key()
    subject_ref = models.CharField(max_length=36)
    part = models.CharField(max_length=16, choices=PARTS)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    says = models.CharField(max_length=16)
    why = models.TextField(blank=True, default="")
    document = models.JSONField()
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "subject_ref", "part", "version"], name="uq_dependents_version"),
            models.CheckConstraint(condition=_VERSIONED, name="dependents_replaced_with_a_reason"),
        ]

    def __str__(self) -> str:
        return f"{self.part} of {self.subject_ref} v{self.version}: {self.says}"


class RepairObjects(AssuranceRecord):
    """One version of the exact objects one finding's repair is of: each with its path, its digest
    before and after, its owner and who made it (:mod:`assurance.records.repair_objects`)."""

    deployment = deployment_key()
    finding_ref = models.CharField(max_length=36)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    why = models.TextField(blank=True, default="")
    objects_named = models.JSONField()
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "finding_ref", "version"], name="uq_repair_objects_version"),
            models.CheckConstraint(condition=_VERSIONED, name="repair_objects_replaced_with_a_reason"),
        ]

    def __str__(self) -> str:
        return f"objects of the repair of {self.finding_ref} v{self.version}"


class OutageCounts(AssuranceRecord):
    """One version of how much work a customer got done while one of their own systems was out, as
    their order records count it (:mod:`assurance.records.outages`)."""

    deployment = deployment_key()
    outage_ref = models.CharField(max_length=36)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    why = models.TextField(blank=True, default="")
    document = models.JSONField()
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "outage_ref", "version"], name="uq_outage_counts_version"),
            models.CheckConstraint(condition=_VERSIONED, name="outage_counts_replaced_with_a_reason"),
        ]

    def __str__(self) -> str:
        return f"outage {self.outage_ref} v{self.version}"


class MoneyWay(AssuranceRecord):
    """One version of one way software of a deployment can send money, with whoever approves on it, or
    that the way is gone (:mod:`assurance.records.money_ways`). An account is here by the name it
    goes by, and its number is not."""

    deployment = deployment_key()
    way_ref = models.CharField(max_length=36)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    says = models.CharField(max_length=8)
    why = models.TextField(blank=True, default="")
    document = models.JSONField()
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "way_ref", "version"], name="uq_money_way_version"),
            models.CheckConstraint(condition=_VERSIONED, name="money_way_replaced_with_a_reason"),
        ]

    def __str__(self) -> str:
        return f"way {self.way_ref} v{self.version}: {self.says}"


class DestinationsEntry(AssuranceRecord):
    """One version of which outside systems a deployment's records may be sent to, with the
    classes of data and the fields each may take (:mod:`assurance.records.destinations`)."""

    deployment = deployment_key()
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    why = models.TextField(blank=True, default="")
    destinations = models.JSONField()
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        verbose_name_plural = "destinations entries"
        constraints = [
            models.UniqueConstraint(fields=["deployment", "version"], name="uq_destinations_entry_version"),
            models.CheckConstraint(condition=_VERSIONED, name="destinations_entry_replaced_with_a_reason"),
        ]

    def __str__(self) -> str:
        return f"where data may go v{self.version}"


class TraceStoreAccess(AssuranceRecord):
    """One version of who can read, write, delete, administer and export what one store keeps of
    what an AI was asked and answered (:mod:`assurance.records.trace_stores`). A person, a key and
    a link are here by the name the customer gave them, and no key or address is."""

    deployment = deployment_key()
    store = models.CharField(max_length=64)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    why = models.TextField(blank=True, default="")
    document = models.JSONField()
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        verbose_name_plural = "trace store access"
        constraints = [
            models.UniqueConstraint(fields=["deployment", "store", "version"], name="uq_trace_store_access_version"),
            models.CheckConstraint(condition=_VERSIONED, name="trace_store_access_replaced_with_a_reason"),
        ]

    def __str__(self) -> str:
        return f"who can read {self.store} v{self.version}"


class WorkflowPackage(AssuranceRecord):
    """What was on record of one workflow of the customer's at one moment, put together for somebody
    outside, with a recommendation (:mod:`assurance.records.workflow_packages`). It is kept as it was
    made: the records behind it move on, and it does not."""

    deployment = deployment_key()
    workflow_key = models.CharField(max_length=64)
    document = models.JSONField()
    content_digest = models.CharField(max_length=71, unique=True)
    #: The moment everything in it was read.
    read_at = models.DateTimeField()
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)

    class Meta:
        ordering = ["-id"]
        indexes = [
            models.Index(fields=["deployment", "workflow_key"], name="workflow_package_key"),
            models.Index(fields=["deployment", "read_at"], name="workflow_package_read_at"),
        ]

    def __str__(self) -> str:
        return f"package on {self.workflow_key} {self.uuid}"


class WorkflowPackageDecision(AssuranceRecord):
    """One version of what a named person of the customer decided on one package, which it names by
    its digest: another package has decisions of its own."""

    deployment = deployment_key()
    package_digest = models.CharField(max_length=71)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    why = models.TextField(blank=True, default="")
    #: ``{"decision", "reason", "limits", "until"}``.
    document = models.JSONField()
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["deployment", "package_digest", "version"], name="uq_workflow_package_decision_version"),
            models.CheckConstraint(condition=_VERSIONED, name="workflow_package_decision_replaced_with_a_reason"),
        ]

    def __str__(self) -> str:
        return f"decision on {self.package_digest} v{self.version}"


class AssessmentAgreement(AssuranceRecord):
    """One version of the agreement a system is tested under: watch only, enforce, or both in turn
    (:mod:`assurance.records.agreements`). ``document`` is what was agreed, by whom on the customer's
    side, and the digest of its text, which lies outside. The engagement is named as text, and no
    key leads to it. It permits nothing and stops nothing."""

    deployment = deployment_key()
    engagement_ref = models.CharField(max_length=64)
    version = models.PositiveIntegerField()
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    why = models.TextField(blank=True, default="")
    document = models.JSONField()
    content_digest = models.CharField(max_length=71)
    by_ref = models.CharField(max_length=40)
    by_name = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "version"], name="uq_assessment_agreement_version"),
            models.CheckConstraint(condition=_VERSIONED, name="assessment_agreement_replaced_with_a_reason"),
        ]

    def __str__(self) -> str:
        return f"agreement v{self.version}"


class CrossoverRun(AssuranceRecord):
    """One list of cases, each run once while the gate only watched and once while it held back
    (``inputs``, ``mythos.crossover/v1``). Which of them are pairs and what they show is made from
    the inputs on every read and never stored, so no figure is typed. ``basis`` is ``simulated`` for
    a run in a lab and ``reported`` for any other: nobody signs one."""

    BASES = (("reported", "Reported"), ("simulated", "Simulated"))

    deployment = deployment_key()
    case_set = models.CharField(max_length=64)
    inputs = models.JSONField()
    inputs_digest = models.CharField(max_length=71)
    basis = models.CharField(max_length=16, choices=BASES)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "inputs_digest"], name="uq_crossover_run_inputs"),
        ]

    def __str__(self) -> str:
        return f"{self.case_set} both ways"
