"""One thread as this side holds it: read back out of its rows, and what a person may do with it now.

Nothing here writes. The state, what is missing for closed and what may go out are the core's to work
out (``mythos_core.handover.thread_state``), from documents whose signatures hold today. A document
whose key no longer counts is left out, with every row about it, and the thread then says that it is
not whole. Nothing stays closed on it.

**One rule is added to the core's, and it can only keep a thread open:** a second try of the other side
counts only where the plan it names is the plan that is here (:func:`assurance.handovers.ours.
plan_differs`). Where it is not, ``same_plan`` is missing.

**Closed here closes no finding.** Nothing that decides on a finding or a release reads this."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import lru_cache

from mythos_core import handover as ho
from mythos_core.outcome import TrustedKey

from . import ours, pairs
from .gate import Asked
from .models import Row
from .pairs import Pair
from .results import Kept

#: The names a page of this service shows for the two sides.
NAMES = {ho.CHECKING: "Athena", ho.TRYING: "Achilles"}


@dataclass(frozen=True)
class Thread:
    pair: Pair
    deployment: object
    number: str
    rows: list[Row]
    #: What the core reads: verified documents, and what happened to them, in order.
    history: list
    #: Whether a document of it could not be read back.
    lost: bool

    @property
    def documents(self) -> list[ho.HandoverVerdict]:
        return [one for one in self.history if isinstance(one, ho.HandoverVerdict)]

    @property
    def opener(self) -> dict | None:
        first = self.documents[0].document if self.documents else None
        return first if first and first["what"] in ho.OPENERS else None

    @property
    def counted(self) -> tuple[ho.HandoverVerdict, ...]:
        return ho.counted(self.history, ho.CHECKING)

    @property
    def ref(self) -> str | None:
        """The finding the thread is about: the one it was opened with, or the one a person named as
        the way in."""
        said = [one.document for one in self.documents if one.document["from"] == ho.CHECKING]
        return next((one["ref"] for one in reversed(said) if one.get("ref")), None)

    def refs(self) -> set[str]:
        """Every finding any document or draft of the thread names."""
        found = [*(one.document for one in self.documents), *(draft_in(row) for row in self.rows if row.draft)]
        return {one["ref"] for one in found if one.get("ref")}


def draft_in(row: Row) -> dict:
    return row.draft["document"]


@lru_cache(maxsize=8192)
def _verified(envelope: bytes, keys: tuple[TrustedKey, ...]) -> ho.HandoverVerdict:
    return ho.verify_handover(envelope, {key.key_id: key for key in keys})


def read(pair: Pair, deployment, number: str, rows: Iterable[Row]) -> Thread:
    rows, history, held, lost = list(rows), [], set(), False
    keys = tuple(pair.keyring.values())
    for row in rows:
        if row.what == Row.DOCUMENT:
            verdict = _verified(bytes(row.envelope), keys)
            if not verdict.authentic or verdict.digest != row.about:
                lost = True
                continue
            held.add(verdict.digest)
            history.append(verdict)
        elif not row.about:
            history.append(ho.Row(row.what))
        elif row.about in held:
            history.append(ho.Row(row.what, row.about))
    return Thread(pair, deployment, number, rows, history, lost)


def system(thread: Thread) -> str:
    """Whether the thread is about a system this side holds itself. Of one it opened it is."""
    if thread.opener is None:
        drafted = not thread.lost and any(row.what == ho.DRAFTED for row in thread.rows)
        return ho.SAME_SYSTEM if drafted else ho.NO_HOST_HELD
    if thread.opener["from"] == ho.CHECKING:
        return ho.SAME_SYSTEM
    return ho.same_system(thread.opener, thread.pair.line, pairs.hosts_of(thread.pair, thread.deployment))


def _of_its_system(thread: Thread, results: Mapping[str, Kept]) -> dict[str, ho.SignedResult]:
    """The results that are of the thread's system: a customer can have more than one."""
    if thread.opener is None:
        return {}
    return {
        digest: kept.result for digest, kept in results.items()
        if ho.same_system(thread.opener, thread.pair.line, [kept.host]) == ho.SAME_SYSTEM
    }


@dataclass(frozen=True)
class Standing:
    """A thread now, for one page or one step."""

    thread: Thread
    state: ho.ThreadState
    system: str
    #: The digests of our own that wait to be fetched, stopped or not known all the same.
    ready: tuple[str, ...]
    #: The stop is known and not in force.
    open: bool
    #: The draft a person may read and say yes to.
    draft: Row | None
    newest: ho.HandoverVerdict | None
    #: The newest document of the other side is taken on, and no stop came since.
    taken_on: bool
    declined: bool
    #: Why each second try does not count for the plan that is here, by the digest of its document.
    differs: Mapping[str, str] = field(default_factory=dict)

    @property
    def may_decline(self) -> bool:
        return bool(
            self.newest and self.newest.document["from"] == ho.TRYING
            and not (self.declined or self.ready or self.state.closing.closed))


def stand(thread: Thread, asked: Asked, results: Mapping[str, Kept], now: datetime) -> Standing:
    its_system, signed = system(thread), _of_its_system(thread, results)
    seen = ours.last_seen(thread.deployment, thread.ref)
    differs = _differs(thread)

    def state(stopped, held):
        return ho.thread_state(
            thread.history, side=ho.CHECKING, now=now, stopped=stopped, system=its_system, results=held, last_seen=seen)

    found = state(asked.stopped, signed)
    if found.counted and any(one.digest in differs for one in found.counted):
        found = _without_those(thread, found, state, asked.stopped, signed, differs)
    ready = () if asked.stopped else state(False, signed).may_go_out
    newest = found.counted[-1] if found.counted else None
    theirs = [one for one in found.counted if one.document["from"] == ho.TRYING]
    fate = _fate(thread.history, theirs[-1].digest, asked.stopped) if theirs else None
    return Standing(
        thread=thread, state=found, system=its_system, ready=ready, open=asked.open,
        draft=None if ready else _draft(thread, newest, fate), newest=newest,
        taken_on=fate == ho.TAKEN_ON, declined=fate == ho.DECLINED, differs=differs)


def going(thread: Thread, asked: Asked, now: datetime) -> ho.ThreadState:
    """What of the thread may go out or has gone, which rests on nothing but its rows and the stop."""
    return ho.thread_state(
        thread.history, side=ho.CHECKING, now=now, stopped=asked.stopped, system=ho.NO_HOST_HELD, results={},
        last_seen=ho.NOT_KNOWN)


def _differs(thread: Thread) -> dict[str, str]:
    """The tries that did not get through and do not count for the plan that is here."""
    found = {}
    for one in thread.documents:
        if one.document["what"] == ho.TRIED and one.document["came_to"] == ho.DID_NOT:
            why = ours.plan_differs(thread.deployment, thread.ref, one.document)
            if why:
                found[one.digest] = why
    return found


def _without_those(thread, found, state, stopped, signed, differs) -> ho.ThreadState:
    """``found`` where a second try that does not count closes nothing, now or before. Such a try rests
    on a signed result, and the state is worked out again without the results only such tries name."""
    tries = [one for one in thread.documents if one.document["what"] == ho.TRIED and one.document["result"]]
    good = {one.document["result"]["digest"] for one in tries if one.digest not in differs}
    bad = {one.document["result"]["digest"] for one in tries if one.digest in differs} - good
    less = state(stopped, {digest: one for digest, one in signed.items() if digest not in bad})
    last = [one for one in found.counted if one.document["what"] == ho.TRIED][-1:]
    if not last or last[0].digest not in differs:
        return less
    missing = {*found.closing.missing, "same_plan"}
    if less.closing.closed:
        # The same signed result under a later replay that does not count: the word is the core's for
        # a thread that both sides have and is not closed.
        less = replace(less, state=ho.OPEN_AGAIN, closed_before=True)
    return replace(less, closing=ho.Closing(tuple(name for name in ho.MISSING if name in missing)))


def _fate(history: list, digest: str, stopped: bool | None) -> str | None:
    """The last word a person of this side said about that document of the other side."""
    fate = None
    for one in history:
        if not isinstance(one, ho.Row):
            continue
        if one.about == digest:
            fate = one.what
        elif one.what == ho.STOPPED and fate == ho.TAKEN_ON:
            fate = None
    return None if stopped and fate == ho.TAKEN_ON else fate


def is_plain_no(document: dict) -> bool:
    """An answer that says of no work that it was done."""
    return document["what"] == ho.CHECKED and document["way_in"] != ho.FOUND


def _draft(thread: Thread, newest: ho.HandoverVerdict | None, fate: str | None) -> Row | None:
    """The newest draft, while it still follows what both sides have. After a stop, a take-back or
    its age it is there again, for a new yes. A "no" goes when the thread is taken on after it."""
    found = [row for row in thread.rows if row.what == ho.DRAFTED]
    if not found or thread.lost:
        return None
    document = draft_in(found[-1])
    if document["answers"] != (newest.digest if newest else None):
        return None
    if is_plain_no(document) and fate == ho.TAKEN_ON:
        said = [row.pk for row in thread.rows if row.what == ho.TAKEN_ON]
        if said and said[-1] > found[-1].pk:
            return None
    return found[-1]
