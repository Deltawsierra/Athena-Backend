"""What the tries of several customers show together, worked out at each reading and kept nowhere.

A lesson is a count over the pieces (:mod:`assurance.handovers.pieces`) with the same words. It changes the
ORDER in which the checks and the classes of repair are proposed (:func:`proposed`), and nothing else: the
same names, each once, with and without it. No gate, block, limit, severity, release or stop reads any of
this, nothing here starts a check or a repair, nobody waits for it, and nothing of it reaches what this
service or its engine learned inside one customer.

**Whose tries.** Of a customer whose recorded contract in force holds the box for learning
(:func:`assurance.contracts.learning.teaching`), whose yes an administrator wrote down
(:class:`assurance.handovers.models.Allowed`), and whose signatures hold today. With no contract recorded no
try of a customer counts for others. No yes is assumed for
anybody. A customer is the name the pairs' file gives it (``tenant``), so two systems of one count as one. It
takes ``ho.LEAST_CUSTOMERS`` of them and ``ho.LEAST_TRIES`` tries, and of one customer at most as many tries
count as of all the others together, the latest ones.

**What a reader could learn about one customer,** by reading before and after it joins or leaves, is kept
small in four ways:

* **Steps, not counts** (:func:`_told`). Tries and customers are told as "at least", in wide steps, and how
  often it was borne out in fifths, never none and never all. The order is worked out from what is told,
  so it gives away nothing more.
* **By the month.** A yes and a try count from the first day of the next month, together with whatever
  else came in the month. No reading changes on the day one customer's answer came.
* **Silence after a leaving.** A yes that is taken back, a contract that no longer allows it, and a customer who
  is removed, are out at the next
  reading, and until the month ends there is no lesson at all, for anybody. So there is no reading just
  without them to hold against the one before.
* **Nobody is named,** and no route says how many customers gave their yes.

**What stays open.** A count that is exact enough to be of use changes by the one customer who joins or
leaves, and no rule on steps closes that whole. Two readings a month apart show at most that a step was
passed, and by whom only to somebody who knows who joined or left. With three customers, two who put their
own numbers together can bound the third's. A key that is withdrawn is out at once and without the silence,
because nothing here tells when it happened."""

from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from fractions import Fraction
from typing import TypeVar

from django.db import DatabaseError, transaction
from django.utils import timezone

from . import core as ho
from . import pairs, results, rows, threads
from .models import Allowed, LessonNote, Piece, Row
from .pieces import CHECKS
from .steps import NotNow

#: The steps in which the numbers of a lesson are told, each as "at least".
TRIES = (5, 10, 20, 50, 100, 200, 500, 1000, 5000)
CUSTOMERS = (3, 5, 10, 20, 50, 100)
#: Below this many repairs nobody is told whether the learned order helped.
LEAST_COMPARED = 20

_SILENT = (
    "nothing is learned for now, because something that counted does not count any more. The order is the shipped one")
_Any = TypeVar("_Any")
logger = logging.getLogger(__name__)


def _now() -> datetime:
    return timezone.now()


def _month(at: datetime) -> datetime:
    return at.astimezone(UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def next_month(at: datetime) -> datetime:
    return _month(_month(at) + timedelta(days=32))


def shipped() -> dict[str, tuple[str, ...]]:
    """What is proposed, in the order it is proposed in without a lesson."""
    return {"checks": CHECKS, "repair_classes": ho.REPAIR_CLASSES}


# --------------------------------------------------------------- what counts now


@dataclass(frozen=True)
class Try:
    """One piece whose signatures hold, when it was made and when its scan was."""

    at: datetime
    piece: ho.Piece
    tried_at: datetime


@dataclass(frozen=True)
class Learned:
    """What counts at one reading. ``why`` says why nothing does, where that is so."""

    month: datetime
    tries: tuple[Try, ...] = field(default=(), repr=False)
    notes: tuple[LessonNote, ...] = ()
    why: str = ""
    until: datetime | None = None
    #: What an administrator can do about it.
    detail: str = ""

    @property
    def all_held(self) -> bool:
        return any(not note.kind for note in self.notes)

    def lessons(self, before: datetime | None = None) -> tuple[ho.Lesson, ...]:
        """The lessons as they are told, from what was there ``before`` the first day of a month: this
        one when none is given."""
        if self.all_held:
            return ()
        before = before or self.month
        found: dict[tuple, dict[str, list[Try]]] = defaultdict(lambda: defaultdict(list))
        for one in self.tries:
            if one.at < before:
                found[one.piece.kind, one.piece.place, one.piece.name][one.piece.customer].append(one)
        held = {(note.kind, note.place, note.name) for note in self.notes}
        counted = [
            one.piece for words, by_customer in found.items() if words not in held
            for one in _none_outweighs(by_customer, lambda one: one.at)
        ]
        everybody = {piece.customer for piece in counted}
        return tuple(_told(lesson) for lesson in ho.lessons(counted, allowed=everybody))


def _none_outweighs(by_customer: Mapping[str, list[_Any]], at: Callable[[_Any], datetime]) -> list[_Any]:
    """All of them, but of one customer at most as many as of the others together: the latest."""
    if not by_customer:
        return []
    most = max(by_customer, key=lambda customer: len(by_customer[customer]))
    others = [one for customer, of in by_customer.items() if customer != most for one in of]
    return others + sorted(by_customer[most], key=at, reverse=True)[:len(others)]


def _step(number: int, steps: tuple[int, ...]) -> int:
    return max(step for step in steps if step <= number)


def _fifths(worked: int, tries: int) -> int:
    """"None of them" and "all of them" would say it of every customer in it, so the share stays
    between one fifth and four."""
    return min(4, max(1, int(Fraction(5 * worked, tries) + Fraction(1, 2))))


def _told(lesson: ho.Lesson) -> ho.Lesson:
    """The lesson in steps."""
    tries = _step(lesson.tries, TRIES)
    return ho.Lesson(
        lesson.kind, lesson.place, lesson.name, tries, tries // 5 * _fifths(lesson.worked, lesson.tries),
        _step(lesson.customers, CUSTOMERS))


def read() -> Learned:
    """What counts now. Where that cannot be told, nothing does, and it says why."""
    from assurance.contracts import learning
    from assurance.customer_data.models import CustomerRemovalStep

    now = _now()
    month, notes, silent = _month(now), _notes(), next_month(now)
    try:
        found = pairs.load()
    except pairs.PairsNotRead:
        why = "the operator's file of pairs could not be read, so nothing is learned now"
        return Learned(month, notes=notes, why=why)
    if CustomerRemovalStep.objects.filter(kind="began", recorded_at__gte=month).exists():
        return Learned(month, notes=notes, why=_SILENT, until=silent)
    yes, taken_back = _who_counts(month)
    try:
        with transaction.atomic():
            stood, stands = learning.teaching(at=month, recorded_before=month), learning.teaching(at=now)
    except DatabaseError:
        logger.exception("the recorded contracts could not be read for the lessons")
        return Learned(month, notes=notes, why="the recorded contracts could not be read, so nothing is learned now")
    counted = {of: pk for of, pk in yes.items() if of[1].casefold() in stood}
    if taken_back or any(customer.casefold() not in stands for _system, customer in counted):
        return Learned(month, notes=notes, why=_SILENT, until=silent)
    here = {(pair.deployment, pair.tenant): None for pair in found.by_number.values()}
    if any(one not in here for one in counted):
        detail = (
            "a system whose tries counted is in no pair of that customer any more: put its line back, or take the "
            "customer's yes back")
        return Learned(month, notes=notes, why=_SILENT, detail=detail)
    detail = "" if len(counted) == len(yes) else (
        "a yes on record does not count, because no recorded contract of that customer allowed learning when the month began")
    return Learned(month, tuple(_tries(found, set(counted))), notes, detail=detail)


def _who_counts(month: datetime) -> tuple[dict[tuple[str, str], int], bool]:
    """The systems whose yes stood when the month began, each with its customer, and whether one was
    taken back since."""
    stood, taken_back = {}, set()
    for row in Allowed.objects.select_related("deployment").only("at", "customer", "allowed", "deployment__uuid"):
        of = (str(row.deployment.uuid), row.customer)
        if row.at < month:
            stood[of] = row
        elif not row.allowed:
            taken_back.add(of)
    counted = {of: row.deployment_id for of, row in stood.items() if row.allowed}
    return {of: pk for of, pk in counted.items() if of not in taken_back}, bool(set(counted) & taken_back)


def _tries(found: pairs.Pairs, counted: set[tuple[str, str]]) -> Iterable[Try]:
    from assurance.models import Deployment

    numbers = [pair for pair in found.by_number.values() if not pair.closed and (pair.deployment, pair.tenant) in counted]
    systems = {str(one.uuid): one for one in Deployment.objects.filter(uuid__in={pair.deployment for pair in numbers})}
    for pair in sorted(numbers, key=lambda one: one.number):
        if pair.deployment in systems:
            yield from of_system(pair, systems[pair.deployment])


def of_system(pair: pairs.Pair, deployment) -> list[Try]:
    """The pair's pieces whose answer and whose scan result are signed by keys that count now."""
    pieces = list(Piece.objects.filter(deployment_id=deployment.pk, pair=pair.number))
    if not pieces:
        return []
    kept, keys = results.of(pair, deployment), tuple(pair.keyring.values())
    written = dict(Row.objects.filter(
        deployment_id=deployment.pk, pair=pair.number, what=Row.DOCUMENT).values_list("about", "envelope"))
    held = []
    for one in pieces:
        envelope = written.get(one.document)
        if one.result not in kept or envelope is None:
            continue
        verdict = threads._verified(bytes(envelope), keys)
        if verdict.authentic and verdict.digest == one.document:
            piece = ho.Piece(pair.tenant, one.kind, one.place, one.name, one.worked)
            held.append(Try(one.at, piece, kept[one.result].result.at))
    return held


# --------------------------------------------------------------- the order


def proposed(kind: str, place: str) -> dict:
    """The checks and the classes of repair for a weak spot of that kind at that place, in the learned
    order, with the shipped one beside it. The same ones, whatever was learned."""
    if kind not in ho.KINDS or place not in ho.PLACES:
        raise ho.HandoverError("unknown_word", "kind or place")
    learned = read()
    moved_by = {one.name: one for one in learned.lessons() if (one.kind, one.place) == (kind, place)}
    return {
        "kind": kind, "place": place,
        **{what: _ordered(names, moved_by, kind, place) for what, names in shipped().items()},
        "says": "An order to take them in. Each of them is proposed either way, and none is started.",
        "why_nothing_learned": learned.why or None,
    }


def _ordered(names: tuple[str, ...], moved_by: Mapping[str, ho.Lesson], kind: str, place: str) -> dict:
    order = ho.in_order(names, moved_by.values(), kind=kind, place=place)
    return {
        "proposed": [
            {
                "name": name, "shipped_at": names.index(name) + 1, "moved": names.index(name) != at,
                #: What was learned of it. Null for one that only made room for another.
                "lesson": as_shown(moved_by[name]) if name in moved_by else None,
            } for at, name in enumerate(order)],
        "shipped": list(names), "moved": order != names,
    }


def as_shown(lesson: ho.Lesson) -> dict:
    fifths = lesson.worked * 5 // lesson.tries
    share = {1: "in about 1 of 5 tries or fewer", 4: "in about 4 of 5 tries or more"}.get(fifths, f"in about {fifths} of 5 tries")
    if lesson.name in CHECKS:
        what, said = "check", f"what {ho.WORDS['source'][lesson.name]} saw let the other side through"
    else:
        what, said = "repair_class", f"the repair \"{ho.WORDS['repair_class'][lesson.name]}\" held at the second try"
    return {
        "what": what, "kind": lesson.kind, "place": lesson.place, "name": lesson.name,
        "tries_at_least": lesson.tries, "borne_out_of_five": fifths, "customers_at_least": lesson.customers,
        "rank": round(float(lesson.rank), 2),
        "says": f"{ho.WORDS['kind'][lesson.kind]}, {ho.WORDS['place'][lesson.place]}: {said} {share}, over at least "
        f"{lesson.tries} tries at {lesson.customers} or more customers",
    }


# --------------------------------------------------------------- does it help


def helped(learned: Learned) -> dict:
    """How often a repair held at the second try, where its class was the one the shipped order names
    first, and where it was the one a lesson had put first. For each repair the lessons are the ones of
    its time, so none is held against what it taught itself. A difference, not its cause."""
    first_shipped, first_learned = defaultdict(list), defaultdict(list)
    names, lessons_of = shipped()["repair_classes"], {}
    for one in learned.tries:
        if one.piece.name not in names:
            continue
        before = _month(one.tried_at)
        if before not in lessons_of:
            lessons_of[before] = learned.lessons(before)
        order = ho.in_order(names, lessons_of[before], kind=one.piece.kind, place=one.piece.place)
        if one.piece.name == names[0]:
            first_shipped[one.piece.customer].append(one)
        if order[0] != names[0] and one.piece.name == order[0]:
            first_learned[one.piece.customer].append(one)
    says = "A difference between repairs that were made, and not what caused it."
    told = {"first_shipped": _held(first_shipped), "first_learned": _held(first_learned)}
    known = all(told.values())
    why = None if known else f"fewer than {LEAST_COMPARED} repairs of either order can be compared yet, or of too few customers"
    return {"known": known, "why": why, **(told if known else dict.fromkeys(told)), "says": says}


def _held(by_customer: Mapping[str, list[Try]]) -> dict | None:
    counted = _none_outweighs(by_customer, lambda one: one.at)
    if len(by_customer) < ho.LEAST_CUSTOMERS or len(counted) < LEAST_COMPARED:
        return None
    held = sum(one.piece.worked for one in counted)
    return {"tries_at_least": _step(len(counted), TRIES), "held_of_five": _fifths(held, len(counted))}


# --------------------------------------------------------------- what an administrator does


def standing_yes(deployment) -> Allowed | None:
    """The system's newest line, where it is a yes."""
    row = Allowed.objects.filter(deployment_id=deployment.pk).order_by("-pk").first()
    return row if row and row.allowed else None


def _systems_of(customer: str) -> list[int]:
    from assurance.models import Deployment

    named = {pair.deployment for pair in pairs.load().by_number.values() if pair.tenant == customer}
    return list(Deployment.objects.filter(uuid__in=named).values_list("pk", flat=True))


def allow(deployment, contract: str, by: int) -> None:
    """The customer's yes, for each of its systems in the file now. One that comes later has none."""
    of = {pair.tenant for pair in pairs.load().of(deployment.uuid) if pair.tenant}
    if len(of) != 1:
        raise NotNow("the file of pairs does not say which customer this system is of")
    [customer] = of
    with rows.alone():
        for system in _systems_of(customer):
            Allowed(at=_now(), deployment_id=system, customer=customer, allowed=True, contract=contract, by=by).save()


def take_back(deployment, by: int) -> None:
    """The yes ends for every system of the customer that ever had one, whatever the file says now."""
    standing = standing_yes(deployment)
    if standing is None:
        raise NotNow("there is no yes of this customer to take back")
    with rows.alone():
        had = Allowed.objects.filter(customer=standing.customer).order_by().values_list("deployment_id", flat=True)
        for system in sorted(set(had)):
            Allowed(at=_now(), deployment_id=system, customer=standing.customer, allowed=False, by=by).save()


def _notes() -> tuple[LessonNote, ...]:
    """What is held now."""
    newest = {(note.kind, note.place, note.name): note for note in LessonNote.objects.all()}
    return tuple(note for note in newest.values() if note.what == LessonNote.HELD)


def note(words: tuple[str, str, str], reason: str, by: int, *, hold: bool) -> None:
    """Hold one lesson, or all of them where the three words are empty, or let it count again."""
    kind, place, name = words
    names = {name for names in shipped().values() for name in names}
    if any(words) and (kind not in ho.KINDS or place not in ho.PLACES or name not in names):
        raise ho.HandoverError("unknown_word", "kind, place or name")
    with rows.alone():
        held = {(one.kind, one.place, one.name) for one in _notes()}
        if hold == (words in held):
            raise NotNow("it is held already" if hold else "it is not held")
        LessonNote(
            at=_now(), what=LessonNote.HELD if hold else LessonNote.COUNTED_AGAIN, kind=kind, place=place, name=name,
            reason=reason, by=by).save()
