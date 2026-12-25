"""One order, asked by one administrator and approved by another, that takes a customer out
of this service, and the list of what went and what stayed.

THE SAFETY RULE. Nothing a stop reads or writes is touched, and no stop waits for more than
one short transaction (:mod:`assurance.short_writes`). What may still run, and what a Stop
still has to reach, stands in the way (:func:`assurance.customer_data.holdings.in_the_way`),
asked again at the start of every run. A run that is ended between two transactions leaves
what it did done, says so in a step of its order, and the same order goes on later.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from contextlib import nullcontext
from datetime import timedelta

from django.db import DatabaseError, connection, transaction
from django.utils import timezone

from assurance.short_writes import in_short_writes
from safety.limit import waiting_at_most

from .catalogue import BEYOND, BY_LABEL, CATALOGUE, REMOVE, SIGNED, UNTOLD, Kind
from .holdings import (
    Customer,
    CustomerDataRefused,
    counted,
    engine_runs,
    find,
    in_the_way,
    model_of,
    others_with_a_host_of,
    rows_of,
)
from .models import CustomerRemovalOrder, CustomerRemovalStep

SCHEMA = "mythos.customer-removal/1"
#: An order not begun in this time is asked again: whoever approves it approves today's.
LIVES = timedelta(days=7)
#: The most digests of signed papers, and the most run ids, one list repeats.
MOST_LISTED = 1000
#: How often the kinds are gone through: a row written meanwhile is met by the next pass.
PASSES = 3
#: On PostgreSQL, the longest a statement of a removal waits for a lock: while it waits it
#: holds the rows of its transaction, and a pause may want one. Refused one, the run is
#: ended and says so, and the same order goes on. On SQLite whoever waits holds nothing.
WAITS_AT_MOST_SECONDS = 0.5

SCAN, SYSTEM, CHANGES = "pentest.PentestScan", "assurance.Deployment", "assurance.DecisionTransition"

#: What a scan that was asked to stop keeps: its row, its run, its times and its Stop.
SCAN_WITHOUT_CONTENT = {
    "target_url": "", "engine_response": None, "target_config": None, "recipient_email": None, "error_message": None,
    "assurance": None, "verdict": None, "pdf_file": None,
}


def _ref(account) -> str:
    return f"user:{account.pk}"


def _may(account) -> None:
    if not (account.is_active and (account.is_superuser or getattr(account, "is_admin", False))):
        raise CustomerDataRefused("not_an_administrator", "only an administrator asks for or approves a removal")


def _steps(order) -> dict[str, CustomerRemovalStep]:
    """The latest step of each kind."""
    return {step.kind: step for step in CustomerRemovalStep.objects.filter(order=order)}


def state_of(order) -> str:
    """``finished``, ``withdrawn``, ``begun``, ``lapsed``, ``approved`` or ``asked``."""
    steps = _steps(order)
    for kind, word in (("finished", "finished"), ("withdrawn", "withdrawn"), ("began", "begun")):
        if kind in steps:
            return word
    if timezone.now() - order.asked_at > LIVES:
        return "lapsed"
    return "approved" if "approved" in steps else "asked"


# ------------------------------------------------------------------------ the two people
def ask(engagements: Iterable[int], systems: Iterable[str], reason: str, *, by) -> CustomerRemovalOrder:
    """Record an order by ``by``. Nothing is removed."""
    _may(by)
    reasons = dict(CustomerRemovalOrder.REASONS)
    if reason not in reasons:
        raise CustomerDataRefused("no_such_reason", f"a reason is one of {', '.join(reasons)}")
    customer = find(engagements, systems)
    return CustomerRemovalOrder.objects.create(named=customer.named, reason=reason, asked_by_ref=_ref(by))


def _step(order, kind: str, by, document: dict | None = None) -> CustomerRemovalStep:
    return CustomerRemovalStep.objects.create(
        order=order, kind=kind, document=document or {}, recorded_by_ref=_ref(by)
    )


def approve(order: CustomerRemovalOrder, *, by) -> CustomerRemovalStep:
    """The second administrator's yes, never the one who asked. Nothing is removed yet."""
    _may(by)
    if state_of(order) != "asked":
        raise CustomerDataRefused("not_waiting", f"this order is {state_of(order)}, and waits for nobody's yes")
    if order.asked_by_ref == _ref(by):
        raise CustomerDataRefused("second_person_required", "whoever asked for a removal does not approve it")
    return _step(order, "approved", by)


def withdraw(order: CustomerRemovalOrder, *, by) -> CustomerRemovalStep:
    """Any administrator's no, until the order has begun."""
    _may(by)
    if state_of(order) not in ("asked", "approved"):
        raise CustomerDataRefused("not_waiting", f"this order is {state_of(order)} and cannot be withdrawn")
    return _step(order, "withdrawn", by)


# --------------------------------------------------------------------------- the removal
def digest_of(value) -> str:
    """The digest of a signed paper as it stands: its canonical JSON (RFC 8259, keys in
    order, no spaces, UTF-8)."""
    said = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(said.encode("utf-8")).hexdigest()


def _signed_papers(customer: Customer) -> list[dict]:
    found = []
    for label in SIGNED:
        kind = BY_LABEL[label]
        for envelope in rows_of(kind, customer).values_list("envelope", flat=True).iterator(chunk_size=50):
            found.append({"kind": kind.said, "digest": digest_of(envelope)})
    return found


def _whose_row_stays(customer: Customer) -> tuple[int, ...]:
    """The systems whose row stays without its content: a paused one, whose pause is read
    from it, and one with a signed claims file, which the database keeps it for."""
    from assurance.models import Deployment
    from assurance.revision import decision_in_force
    from claimsfile.models import ClaimsFileVersion

    paused = {
        row.pk for row in Deployment._base_manager.filter(pk__in=customer.systems)
        if Deployment.Decision.PAUSED in (row.decision, decision_in_force(row).decision)
    }
    signed = ClaimsFileVersion._base_manager.filter(deployment_id__in=customer.systems)
    return tuple(sorted(paused | set(signed.values_list("deployment_id", flat=True))))


def _in_order(kinds: Iterable[Kind]) -> tuple[list[Kind], list[tuple[Kind, str]]]:
    """``kinds`` with every row before the row it points at, and the columns that are
    emptied first because two kinds point at each other, or one at itself."""
    models = {model_of(kind): kind for kind in kinds}
    points_at: dict = {model: set() for model in models}
    emptied = []
    for model, kind in models.items():
        for field in model._meta.concrete_fields:
            target = field.related_model if field.is_relation else None
            if target not in models:
                continue
            if field.null and (target is model or _points(target, model, models)):
                emptied.append((kind, field.name))
            elif target is not model:
                points_at[model].add(target)
    ordered: list[Kind] = []
    while points_at:
        free = sorted((m for m in points_at if not any(m in to for to in points_at.values())), key=lambda m: m.__name__)
        if not free:
            raise CustomerDataRefused(
                "no_order", f"these tables point at each other: {', '.join(sorted(m.__name__ for m in points_at))}"
            )
        for model in free:
            ordered.append(models[model])
            del points_at[model]
    return ordered, emptied


def _points(origin, target, models) -> bool:
    """Whether ``origin`` points at ``target``, over any number of the kinds removed."""
    seen, todo = set(), [origin]
    while todo:
        model = todo.pop()
        if model in seen:
            continue
        seen.add(model)
        for field in model._meta.concrete_fields:
            if field.is_relation and field.related_model in models:
                if field.related_model is target:
                    return True
                todo.append(field.related_model)
    return False


def _overwrite_what_goes() -> bool | None:
    """Ask the database to write over what it removes. True where it says that it does, None
    where it is another database and does not say."""
    if connection.vendor != "sqlite":
        return None
    with connection.cursor() as cursor:
        cursor.execute("PRAGMA secure_delete = ON")
        cursor.execute("PRAGMA secure_delete")
        row = cursor.fetchone()
    return bool(row and row[0])


def _remove(model, keys: list, **still) -> None:
    """Remove these rows by their keys and nothing else: no cascade, no signal, and past the
    refusal of an append-only table, which is for those who write and not for this order.
    ``still``: what has to hold of a row in the statement that removes it."""
    model._base_manager.filter(pk__in=keys, **still)._raw_delete(using=connection.alias)


def _reports(customer: Customer):
    """The scans that hold a report file."""
    return rows_of(BY_LABEL[SCAN], customer).exclude(pdf_file__isnull=True).exclude(pdf_file="")


def _take_reports(customer: Customer) -> list[int]:
    """Remove the report file of each scan. The scans whose file could not be removed: their
    row stays as it is, or nobody would know where the file lies."""
    held = []
    for scan in list(_reports(customer).only("pk", "pdf_file")):
        try:
            scan.pdf_file.storage.delete(scan.pdf_file.name)
        except Exception:  # noqa: BLE001 - said in the list, by its kind alone; the row keeps the file's name
            held.append(scan.pk)
    return held


def _scans(customer: Customer, unread: list[int]) -> None:
    kind = BY_LABEL[SCAN]
    model = model_of(kind)
    unread += _take_reports(customer)
    rows = rows_of(kind, customer).exclude(pk__in=unread)
    others = list(rows.filter(stop_requested_at__isnull=True).values_list("pk", flat=True))
    # A Stop asked for since that list was read keeps its row, by the statement itself.
    in_short_writes(others, lambda keys: _remove(model, keys, stop_requested_at__isnull=True))
    asked = list(rows.exclude(target_url="").values_list("pk", flat=True))
    in_short_writes(asked, lambda keys: model._base_manager.filter(pk__in=keys).update(**SCAN_WITHOUT_CONTENT))


def _records(customer: Customer) -> None:
    """Remove every row that a system's record is made of, each before the one it points at."""
    kinds, emptied = _in_order(kind for kind in CATALOGUE if kind.does == REMOVE)
    for _pass in range(PASSES):
        for kind, column in emptied:
            model = model_of(kind)
            keys = list(rows_of(kind, customer).filter(**{f"{column}__isnull": False}).values_list("pk", flat=True))
            in_short_writes(
                keys, lambda some, model=model, column=column: model._base_manager.filter(pk__in=some)
                .update(**{column: None})
            )
        met = 0
        for kind in kinds:
            keys = list(rows_of(kind, customer).values_list("pk", flat=True))
            in_short_writes(keys, lambda some, model=model_of(kind): _remove(model, some))
            met += len(keys)
        if not met:
            break


def _systems(customer: Customer, order) -> None:
    from assurance.decision import recompute_decision
    from assurance.models import Deployment
    from assurance.revision import decision_in_force

    changes = model_of(BY_LABEL[CHANGES])
    stays = _whose_row_stays(customer)
    for system in (pk for pk in customer.systems if pk not in stays):
        keys = list(changes._base_manager.filter(deployment_id=system).values_list("pk", flat=True))

        def write(some, system=system):
            # The row and its log go together, and neither where it was paused meanwhile.
            held = Deployment._base_manager.select_for_update(no_key=True).filter(pk=system).first()
            if held is None or Deployment.Decision.PAUSED in (held.decision, decision_in_force(held).decision):
                return
            _remove(changes, some)
            if not changes._base_manager.filter(deployment_id=system).exists():
                _remove(Deployment, [system])

        in_short_writes(keys or [0], write)
    stays = _whose_row_stays(customer)
    without = _name_without(order)
    for row in Deployment._base_manager.filter(pk__in=stays).exclude(name=without):
        with transaction.atomic():
            Deployment._base_manager.filter(pk=row.pk).update(
                name=without, description="", owner=None, check_coverage={}, check_coverage_at=None,
                evidence_incomplete=False, last_complete_scan_at=None,
            )
        # The one writer of a decision: with nothing left to read it says that there is none,
        # and a pause that is in force stays in force.
        recompute_decision(Deployment.objects.get(pk=row.pk))


def _began(order: CustomerRemovalOrder, by) -> tuple[Customer, dict]:
    """The customer of this order as it was when it began: a scan is known by the system it
    fed, and that is gone after a run that was ended half way."""
    first = _steps(order).get("began")
    if first is not None:
        said = first.document
        customer = Customer(
            tuple(said["engagements"]), tuple(said["systems"]), tuple(order.named["systems"]), tuple(said["scans"]), ()
        )
        blocked = in_the_way(customer)
        if blocked:
            raise CustomerDataRefused("in_the_way", "; ".join(blocked))
        return customer, said
    customer = find(order.named["engagements"], order.named["systems"])
    if customer.named != order.named:
        raise CustomerDataRefused(
            "changed_since", "what these permissions cover has changed since the order was asked for: ask again"
        )
    blocked = in_the_way(customer)
    if blocked:
        raise CustomerDataRefused("in_the_way", "; ".join(blocked))
    papers, runs, lines = _signed_papers(customer), engine_runs(customer), counted(customer)
    said = {
        "engagements": list(customer.engagements), "systems": list(customer.systems), "scans": list(customer.scans),
        "before": {line["table"]: line["rows"] for line in lines if "rows" in line},
        "say_a_name_or_host": {
            line["table"]: line["say_a_name_or_host"] for line in lines if "say_a_name_or_host" in line
        },
        "report_files": _reports(customer).count(),
        "signed_papers": papers[:MOST_LISTED], "signed_papers_left_out": max(0, len(papers) - MOST_LISTED),
        "engine_runs": runs[:MOST_LISTED], "engine_runs_left_out": max(0, len(runs) - MOST_LISTED),
        "others_with_a_host_of_theirs": others_with_a_host_of(customer)[:MOST_LISTED],
    }
    _step(order, "began", by, said)
    return customer, said


def carry_out(order: CustomerRemovalOrder, *, by) -> dict:
    """Carry out an approved order, or go on with one that was ended half way, and return
    its list. ``by`` is one of the two who asked for it and approved it."""
    _may(by)
    state = state_of(order)
    if state not in ("approved", "begun"):
        raise CustomerDataRefused("not_approved", f"this order is {state}: only an approved order is carried out")
    if _ref(by) not in (order.asked_by_ref, _steps(order)["approved"].recorded_by_ref):
        raise CustomerDataRefused("not_one_of_the_two", "one of the two who asked for and approved it carries it out")
    customer, said = _began(order, by)
    overwrites = _overwrite_what_goes()
    unread: list[int] = []  # the scans whose report file could not be removed
    little = waiting_at_most(WAITS_AT_MOST_SECONDS) if connection.vendor == "postgresql" else nullcontext()
    try:
        with little:
            _records(customer)
            _systems(customer, order)
            _scans(customer, unread)
    except BaseException as ended:
        _say_it_stopped(order, by, customer, said, unread, overwrites, ended)
        raise
    document = _the_list(order, customer, said, unread, overwrites)
    _step(order, "finished", by, document)
    return document


def _say_it_stopped(order, by, customer, said, unread, overwrites, ended: BaseException) -> None:
    """A step that says how far a run came. One that cannot be written is let go: what went
    is gone all the same, and the order still reads begun."""
    try:
        document = _the_list(order, customer, said, unread, overwrites, ended=type(ended).__name__)
        _step(order, "stopped", by, document)
    except DatabaseError:
        pass


def _name_without(order) -> str:
    return f"removed by order {order.uuid}"


def _without_content(kind: Kind, customer: Customer, order) -> int:
    """The rows of a scan or a system that stay without what they held."""
    rows = rows_of(kind, customer)
    if kind.label == SCAN:
        return rows.filter(target_url="", stop_requested_at__isnull=False).count()
    return rows.filter(name=_name_without(order)).count() if kind.label == SYSTEM else 0


def _the_list(order, customer, said, unread, overwrites, *, ended: str | None = None) -> dict:
    """What went and what stayed, counted from what is there now and not from what a run
    believes it did. Counts, ids, digests and fixed sentences: no name, no host and no text
    of the customer's."""
    before, lines, open_ends = said["before"], [], []
    for kind in CATALOGUE:
        if model_of(kind) is None or (kind.label not in before and kind.label not in said["say_a_name_or_host"]):
            continue
        line = {"kind": kind.said, "table": kind.label}
        if kind.label in before:
            now, without = rows_of(kind, customer).count(), _without_content(kind, customer, order)
            files = len(unread) if kind.label == SCAN else 0
            line |= {
                "before": before[kind.label], "removed": max(0, before[kind.label] - now),
                "kept_without_content": without, "not_readable": files, "kept": max(0, now - without - files),
            }
            if (kind.does == REMOVE or kind.label in (SCAN, SYSTEM)) and line["kept"]:
                open_ends.append(f"{line['kept']} rows of {kind.said} are still there as they were")
            if files:
                open_ends.append(f"the report file of {files} {kind.said} could not be removed, and their rows stay")
        if kind.label == SCAN:
            line["report_files_removed"] = max(0, said["report_files"] - _reports(customer).count())
        mentions = said["say_a_name_or_host"].get(kind.label)
        if mentions is not None:
            line["say_a_name_or_host"] = mentions
            if mentions and kind.does == UNTOLD:
                open_ends.append(f"{mentions} rows of {kind.said} hold a name or a host of theirs: look at them")
        if kind.why and (line.get("kept") or line.get("kept_without_content") or mentions is not None):
            line["why"] = kind.why
        lines.append(line)
    if ended is not None:
        open_ends.append(f"the run was ended before its end ({ended}): carry out the same order again")
    steps = _steps(order)
    return {
        "schema": SCHEMA,
        "order": str(order.uuid),
        "named": order.named,
        "reason": order.reason,
        "asked_by": order.asked_by_ref,
        "approved_by": steps["approved"].recorded_by_ref,
        "began_at": steps["began"].recorded_at.isoformat(),
        "written_at": timezone.now().isoformat(),
        "complete_for_this_service": not open_ends,
        "open_ends": open_ends,
        "kinds": lines,
        "signed_papers": said["signed_papers"],
        "signed_papers_left_out": said["signed_papers_left_out"],
        "engine_runs": said["engine_runs"],
        "engine_runs_left_out": said["engine_runs_left_out"],
        "other_permissions_with_a_host_of_theirs": said["others_with_a_host_of_theirs"],
        "the_database_writes_over_what_it_removes": overwrites,
        "not_reached": list(BEYOND),
    }


def list_of(order: CustomerRemovalOrder) -> dict | None:
    """The newest list of an order: of its end, or of where a run stopped."""
    steps = _steps(order)
    last = steps.get("finished") or steps.get("stopped")
    return None if last is None else last.document
