"""What a person does with a thread, and what the wire gives out: each reads, decides and writes under
the one lock (:func:`assurance.handovers.rows.alone`), after the stop was asked outside of it. What is
on record of a stop is read once more inside.

* **Yes, and taking on,** need the stop to be known and not in force (:mod:`assurance.handovers.gate`).
* **Taking back, declining and drafting** do not: they let nothing out.
* **Nothing here starts anything, and nothing here changes a finding, a plan or a decision.** Taking a
  thread on writes that somebody did.

Whoever may do it is told by the routes (:mod:`assurance.handovers.views`) and once more here for a
yes, whose role stands in the signed document."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.utils import timezone
from mythos_core import handover as ho
from mythos_core.outcome import canonical_bytes

from assurance.models import Finding

from . import drafts, ours, results, rows, threads
from .gate import Asked
from .models import Row
from .pairs import Pair

#: The most one answer of the wire holds, and the most drafts the service writes for a pair in a run.
GIVEN_OUT = 20
DRAFTED_AT_ONCE = 20


class NotNow(Exception):
    """This step cannot be taken on the thread as it stands. The text is for a person."""


class Stopped(NotNow):
    """The customer's work is stopped, or it is not known whether it is."""

    def __init__(self, asked: Asked):
        super().__init__(f"{asked.why}; nothing goes out and nothing is taken on")
        self.stopped = asked.stopped


@dataclass(frozen=True)
class At:
    """One thread of one pair of the deployment, and what the stop answered."""

    deployment: object
    pair: Pair
    number: str
    asked: Asked

    def write(self, what: str, **more) -> Row:
        row = Row(what=what, deployment_id=self.deployment.pk, pair=self.pair.number, handover=self.number, **more)
        row.save()
        return row

    def stand(self, asked: Asked, kept: Mapping) -> threads.Standing:
        found = rows.of(self.deployment.pk, self.pair.number, self.number)
        thread = threads.read(self.pair, self.deployment, self.number, found.get(self.number, []))
        return threads.stand(thread, asked, kept, timezone.now())

    @contextmanager
    def standing(self, *, going: bool = False):
        """The thread as it stands, held still for one step. ``going``: only while nothing is stopped."""
        kept = results.of(self.pair, self.deployment)
        self.stand(self.asked, kept)  # every signature is checked before the lock is taken
        with rows.alone():
            asked = self.asked.again(self.deployment.pk)
            asked.write(self.deployment.pk)
            if asked.open or not going:
                yield self.stand(asked, kept)
                return
        raise Stopped(asked)


def _newest(standing: threads.Standing, digest: str) -> ho.HandoverVerdict:
    newest = standing.newest
    if newest is None or newest.digest != digest:
        raise NotNow("something newer was written in this thread; read it again first")
    return newest


def draft(pair: Pair, deployment, document: dict, by: int) -> Row:
    """A draft that opens a new thread."""
    with rows.alone():
        row = drafts.row(pair, deployment, document, by)
        row.save()
        return row


def _held_to_be_taken_on(standing: threads.Standing) -> None:
    """Of a thread the other side has written in. One nobody there answered yet needs no taking on."""
    if any(one.document["from"] == ho.TRYING for one in standing.state.counted) and not standing.taken_on:
        raise NotNow("an answer that says work was done needs the thread to be taken on first")


def draft_answer(at: At, by: int, make: Callable[[threads.Standing], dict], chosen: Mapping | None = None) -> Row:
    with at.standing() as standing:
        if standing.newest is None:
            raise NotNow("there is nothing to answer yet")
        if standing.ready:
            raise NotNow("an answer waits to be fetched; take it back first")
        if standing.newest.document["round"] >= ho.LAST_ROUND:
            raise NotNow("this thread has had its last round")
        document = make(standing)
        if not threads.is_plain_no(document):
            _held_to_be_taken_on(standing)
        return at.write(ho.DRAFTED, draft={"document": document, "chosen": dict(chosen or {})}, by=by)


def role_of(person) -> str | None:
    """The word a signed yes has for this person's role, or None for one who may not say it."""
    if person.is_admin:
        return "administrator"
    return "analyst" if person.is_analyst else None


def hand_over(at: At, number: int, person, our_key: Ed25519PrivateKey) -> str:
    """The yes to the draft in row ``number``, which is the one the person read."""
    role = role_of(person)
    if role is None:
        raise NotNow("only an administrator or an analyst says yes")
    with at.standing(going=True) as standing:
        if standing.ready:
            raise NotNow("it was handed over already and waits to be fetched")
        if standing.draft is None or standing.draft.pk != number:
            raise NotNow("this is not the draft that stands now; read it again first")
        found = threads.draft_in(standing.draft)
        if found["what"] == ho.CHECKED and not threads.is_plain_no(found):
            _held_to_be_taken_on(standing)
        _still_so(at, standing, found)
        document = ho.say_yes(found, role=role, by=person.pk, at=timezone.now())
        problem = ho.follow_problem(document, standing.state.counted)
        if problem:
            raise NotNow(f"the other side would refuse it: {ho.REASONS[problem]}")
        envelope = canonical_bytes(ho.sign_handover(document, our_key))
        digest = ho.handover_digest(document)
        at.write(Row.DOCUMENT, about=digest, envelope=envelope, by=person.pk)
        return digest


def _still_so(at: At, standing: threads.Standing, found: dict) -> None:
    """Whether this service's own record still says what the draft does: a plan can have a newer
    version by now, and the weak spot can have been seen again."""
    if found["what"] == ho.WEAK_SPOT:
        finding = ours.finding(at.deployment, found["ref"])
        problem = "that finding is no longer on record" if finding is None else drafts.problem(finding)
        if problem:
            raise NotNow(problem)
    elif not threads.is_plain_no(found):
        chosen = standing.draft.draft["chosen"]
        try:
            now = drafts.answer(standing.thread, standing.newest, chosen, standing.draft.at)
        except drafts.NotDrafted as exc:
            raise NotNow(str(exc)) from None
        # Where nothing was checked, the date is only that of the draft.
        same = found if found["own_check"] != ho.NOT_CHECKED else {**found, "checked_at": now["checked_at"]}
        if now != same:
            raise NotNow("this service's own record says something else by now; write the draft again")


def take_back(at: At, digest: str, by: int) -> None:
    with at.standing() as standing:
        if digest not in standing.ready:
            raise NotNow("it does not wait to be fetched: it was fetched, or its yes has ended")
        at.write(ho.WITHDRAWN, about=digest, by=by)


def take_on(at: At, digest: str, by: int) -> None:
    with at.standing(going=True) as standing:
        _newest(standing, digest)
        if standing.system != ho.SAME_SYSTEM:
            raise NotNow("it is not shown to be about a system this side holds itself")
        if not standing.state.may_take_on:
            raise NotNow("it does not wait to be taken on")
        at.write(ho.TAKEN_ON, about=digest, by=by)


def decline(at: At, digest: str, why: str, by: int) -> None:
    """Not for us. The "no" to the other side is drafted with it and leaves with its own yes."""
    with at.standing() as standing:
        newest = _newest(standing, digest)
        if not standing.may_decline:
            raise NotNow("it does not wait for an answer of this side")
        at.write(ho.DECLINED, about=digest, why=why, by=by)
        if newest.document["round"] < ho.LAST_ROUND:
            at.write(ho.DRAFTED, draft={"document": drafts.plain_no(newest), "chosen": {}})


def give_out(deployment, pair: Pair, asked: Asked, after: int) -> tuple[list[dict], bool]:
    """The documents above ``after``, each written down as fetched before this returns."""

    def may_go(asked: Asked) -> list[tuple[Row, bool]]:
        found = []
        for number, thread in rows.of(deployment.pk, pair.number).items():
            above = [row for row in thread if row.what == Row.DOCUMENT and row.pk > after]
            if not above:
                continue
            state = threads.going(threads.read(pair, deployment, number, thread), asked, timezone.now())
            # What came from the other side is counted too, and is not ours to give.
            fetched = {one.digest for one in state.counted if one.document["from"] == ho.CHECKING}
            for row in above:
                ready = row.about in state.may_go_out
                if ready or row.about in fetched:
                    found.append((row, ready))
        return sorted(found, key=lambda one: one[0].pk)

    if asked.open:
        may_go(asked)  # every signature is checked before the lock is taken
    with rows.alone():
        asked = asked.again(deployment.pk)
        asked.write(deployment.pk)
        if not asked.open:
            return [], False
        found = may_go(asked)
        for row, ready in found[:GIVEN_OUT]:
            if ready:
                Row(
                    what=ho.FETCHED, deployment_id=deployment.pk, pair=row.pair, handover=row.handover,
                    about=row.about).save()
    given = [{"row": row.pk, "envelope": json.loads(bytes(row.envelope))} for row, _ in found[:GIVEN_OUT]]
    return given, len(found) > GIVEN_OUT


def draft_what_is_new(deployment, pair: Pair, asked: Asked) -> int:
    """The service's own drafts (:func:`assurance.handovers.drafts.by_itself`). Each waits for a
    person, like any other draft."""
    found = Finding.objects.filter(
        deployment_id=deployment.pk, last_seen__gt=timezone.now() - ho.MAX_AGE).select_related("scan")
    offered = [one for one in found.prefetch_related("evidence").order_by("last_seen", "pk")
               if drafts.by_itself(pair, deployment, one)]
    made = 0
    with rows.alone():
        asked.again(deployment.pk).write(deployment.pk)
        named = set()
        for number, thread in rows.of(deployment.pk, pair.number).items():
            named |= threads.read(pair, deployment, number, thread).refs()
        for finding in offered:
            if made == DRAFTED_AT_ONCE:
                break
            if str(finding.uuid) in named:
                continue
            try:
                document = drafts.opening(pair, deployment, finding)
            except drafts.NotDrafted:
                continue  # it was seen on another system than this pair
            drafts.row(pair, deployment, document, None).save()
            made += 1
    return made
