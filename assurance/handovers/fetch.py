"""Fetching what the other side has handed over. ``manage.py fetch_handovers`` runs it, by the
operator's timer every five minutes, in a process of its own.

For each pair, in another order each time: the stop is asked, and before each page again; what stands
above the last row read is fetched from the other side's ``GET /api/handovers/out/``; each document is
taken in or refused (``mythos_core.handover.take_in``). What is taken in waits for a person. Then the
signed scan results those documents name are fetched, each by name, and kept where the signature
holds for the tenant on the pair's own line. Nothing is sent to the other side: it fetches from here
in the same way.

* **Bounded:** :data:`LONGEST_S` in all, :data:`TOTAL_S` for one call, :data:`LARGEST` bytes of it
  (:data:`LARGEST_RESULT` of a scan result).
* **Never two at once.** A second run finds the first one's turn and ends. A turn lapses by itself.
* **A refusal** is kept with its code, the digest of what came and the time, never with what came, and
  at most :data:`REFUSED_A_DAY` for each pair in a day. The next one is read all the same.
* **One dated ahead of the clock here** is not passed over: the pair is left there until the next run.

It also writes the service's own drafts (:func:`assurance.handovers.steps.draft_what_is_new`), and what the
answered tries showed (:func:`assurance.handovers.pieces.make`). What cannot be written now is written by
the next run."""

from __future__ import annotations

import contextlib
import random
import time
from dataclasses import dataclass, field
from datetime import timedelta

import requests
from django.db.models import Q
from django.utils import timezone
from mythos_core import strict
from mythos_core.outcome import canonical_bytes

from assurance import observed_outcomes
from assurance.models import Deployment
from safety import outbound

from . import core as ho
from . import gate, pairs, pieces, results, rows, steps, threads
from .models import KeptResult, Reading, Refusal, Row, Turn
from .pairs import Pair

LONGEST_S = 30.0
TOTAL_S = 10.0
CONNECT_S = 3.05
LARGEST = 1024 * 1024
#: Of a scan result, which comes with the record of each case: as much as an engine's answer may be.
LARGEST_RESULT = 4 * 1024 * 1024
REFUSED_A_DAY = 100
KEY_HEADER = "X-Handover-Key"
#: This service's own reasons for a refusal, beside ``mythos_core.handover.REASONS``.
RESULT_NOT_HELD = "result_does_not_hold"
OWN_REASONS = {
    RESULT_NOT_HELD: "the scan result a document names is not signed by an engine this service trusts, for that customer and "
    "its own system",
}
_FETCHING = "fetching"


class AlreadyFetching(Exception):
    pass


class _NotRead(Exception):
    """Why nothing more is read of this pair in this run."""


@dataclass
class Fetched:
    taken: int = 0
    refused: int = 0
    drafted: int = 0
    results: int = 0
    #: What was not read, and why, for the operator's log.
    not_done: list[str] = field(default_factory=list)


@contextlib.contextmanager
def _alone():
    """One run at a time, by a turn that lapses when a run could no longer be going on. No lock and no
    transaction is held while the other side is asked."""
    now = timezone.now()
    until = now + timedelta(seconds=LONGEST_S)
    with rows.alone():
        Turn.objects.get_or_create(name=_FETCHING)
        free = Q(until__isnull=True) | Q(until__lte=now)
        if not Turn.objects.filter(free, name=_FETCHING).update(until=until):
            raise AlreadyFetching()
    try:
        yield
    finally:
        with contextlib.suppress(rows.NotWritten), rows.alone():
            Turn.objects.filter(name=_FETCHING, until=until).update(until=None)


def fetch() -> Fetched:
    done, until = Fetched(), time.monotonic() + LONGEST_S
    found = list(pairs.load().by_number.values())
    with _alone():
        for pair in random.sample(found, len(found)):
            why = pair.closed
            if not why:
                deployment = Deployment.objects.select_related("engagement").filter(uuid=pair.deployment).first()
                if deployment is None:
                    why = "this service has no such system"
                else:
                    whole = False
                    try:
                        _documents(deployment, pair, until, done)
                        whole = True
                        _results(deployment, pair, until, done)
                    except (_NotRead, rows.NotWritten) as exc:
                        why = str(exc)
                    _note(deployment, pair, why, whole)
                    if whole:
                        with contextlib.suppress(rows.NotWritten):
                            pieces.make(deployment, pair)
            if why:
                done.not_done.append(f"{pair.number}: {why}")
    return done


def _note(deployment, pair: Pair, why: str, whole: bool) -> None:
    """``whole``: every document was read. A result that did not come is said beside that."""
    now = timezone.now()
    read = {"read_at": now} if whole else {}
    with rows.alone():
        Reading.objects.update_or_create(
            deployment=deployment, pair=pair.number, defaults={"tried_at": now, "why": why[:300], **read})


def _going(deployment, until: float) -> gate.Asked:
    """The stop, asked anew. Only an answer that says "not stopped" lets anything be asked for."""
    if time.monotonic() > until - TOTAL_S / 2:
        raise _NotRead("the time was up")
    asked = gate.ask(deployment.pk)
    if not asked.open:
        with rows.alone():
            asked.write(deployment.pk)
        raise _NotRead(asked.why)
    return asked


def _documents(deployment, pair: Pair, until: float, done: Fetched) -> None:
    first, more = True, True
    while more:
        asked = _going(deployment, until)
        if first:
            done.drafted += steps.draft_what_is_new(deployment, pair, asked)
            first = False
        kept = Reading.objects.filter(pair=pair.number, deployment_id=deployment.pk)
        after = kept.values_list("after", flat=True).first() or 0
        page, more = _page(pair, after, until)
        for number, envelope in page:
            _take_in(deployment, pair, number, envelope, done)


def _asked(pair: Pair, path: str, until: float, *, limit: int = LARGEST, **params):
    """One answer of the other side, whatever its status."""
    try:
        return outbound.get(
            f"{pair.address}/api/handovers/out/{path}", params={"pair": pair.number, **params},
            headers={KEY_HEADER: ho.wire_key(pair.line.pair_key, pair.number)}, timeout=(CONNECT_S, TOTAL_S),
            total=max(1.0, min(TOTAL_S, until - time.monotonic())), limit=limit)
    except outbound.AnswerTooLarge:
        raise _NotRead(f"the other side's answer is larger than {limit} bytes") from None
    except requests.exceptions.RequestException:
        raise _NotRead("the other side could not be reached, or broke off its answer") from None


def _page(pair: Pair, after: int, until: float) -> tuple[list[tuple[int, object]], bool]:
    """One page of documents, held to its form. Nothing of it is judged here."""
    answer = _asked(pair, "", until, after=after)
    if answer.status_code != 200:
        raise _NotRead(f"the other side answered {answer.status_code}")
    try:
        said = strict.loads(answer.content)
        page = [(one["row"], one["envelope"]) for one in said["handovers"]]
        numbers = [number for number, _ in page]
        in_order = all(type(n) is int and n < 2**63 for n in numbers) and numbers == sorted(set(numbers))
        if not in_order or len(page) > steps.GIVEN_OUT or any(n <= after for n in numbers):
            raise ValueError
        more = said["more"] is True and bool(page)
    except (ValueError, KeyError, TypeError):
        raise _NotRead("what answered did not answer as the other side does") from None
    return page, more


def _refuse(deployment, pair: Pair, code: str, received: str | None, done: Fetched) -> None:
    today = Refusal.objects.filter(
        deployment=deployment, pair=pair.number, at__gt=timezone.now() - timedelta(days=1))
    if today.count() < REFUSED_A_DAY:
        Refusal(deployment_id=deployment.pk, pair=pair.number, code=code, received=received or "").save()
    done.refused += 1


def _take_in(deployment, pair: Pair, number: int, envelope, done: Fetched) -> None:
    now = timezone.now()
    with rows.alone():

        def held(handover: str):
            thread = rows.of(deployment.pk, pair.number, handover).get(handover, [])
            return threads.read(pair, deployment, handover, thread).counted

        taken = ho.take_in(envelope, pair.line, held=held, now=now)
        if taken.read_again:
            raise _NotRead(f"a document waits: {taken.reason}")
        code = taken.code
        if taken.outcome == ho.TAKEN:
            document = taken.verdict.document
            elsewhere = Row.objects.filter(handover=document["handover"]).exclude(
                pair=pair.number, deployment_id=deployment.pk)
            if elsewhere.exists():
                code = "another_pair"  # a thread is of one pair, whatever another one's key signs
            else:
                Row(
                    what=Row.DOCUMENT, deployment_id=deployment.pk, pair=pair.number, handover=document["handover"],
                    about=taken.verdict.digest, envelope=canonical_bytes(envelope)).save()
                done.taken += 1
        if code not in (ho.TAKEN, ho.HELD_ALREADY):
            _refuse(deployment, pair, code, taken.received, done)
        Reading.objects.update_or_create(deployment=deployment, pair=pair.number, defaults={"after": number})


def _results(deployment, pair: Pair, until: float, done: Fetched) -> None:
    """The signed result of each document of theirs that names one this side has not kept."""
    held = set(KeptResult.objects.filter(
        deployment=deployment, pair=pair.number).values_list("digest", flat=True))
    day = timezone.now() - timedelta(days=1)
    held |= set(Refusal.objects.filter(
        deployment=deployment, pair=pair.number, code=RESULT_NOT_HELD, at__gt=day).values_list("received", flat=True))
    wanted: dict[str, str] = {}
    for number, found in rows.of(deployment.pk, pair.number).items():
        for one in threads.read(pair, deployment, number, found).documents:
            named = one.document["result"] if one.document["from"] == ho.TRYING else None
            if named and named["digest"] not in held:
                wanted[named["digest"]] = number
    keyring = observed_outcomes.trusted_keyring() if wanted else None
    if wanted and keyring is None:
        raise _NotRead("a document names a signed result, and this service has no keyring it can read now")
    not_given = 0
    for digest, number in wanted.items():
        _going(deployment, until)
        answer = _asked(pair, f"{number}/result/", until, limit=LARGEST_RESULT, digest=digest)
        if answer.status_code == 404:
            not_given += 1  # it no longer holds there; the others are asked for all the same
            continue
        if answer.status_code != 200:
            raise _NotRead(f"the other side answered {answer.status_code} for a result it named")
        now = timezone.now()
        raw = results.signed_part(answer.content)
        read = None if raw is None else results.read(raw, pair, deployment, keyring, now)
        with rows.alone():
            if read is None or read.result.digest != digest:
                _refuse(deployment, pair, RESULT_NOT_HELD, digest, done)
            elif not KeptResult.objects.filter(deployment=deployment, pair=pair.number, digest=digest).exists():
                KeptResult(
                    at=now, deployment_id=deployment.pk, pair=pair.number, digest=digest, answer=raw).save()
                done.results += 1
    if not_given:
        raise _NotRead(f"the other side does not give {not_given} of the signed results its documents name")
