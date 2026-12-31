"""The handovers for the people of one system, under ``/api/handovers/deployments/<uuid>/``.

**Who.** An administrator, the system's owner, and whoever the operator's line of a pair names as
given this system (``people``, :mod:`assurance.handovers.pairs`). This is narrower than the rest of this
service, where every analyst reads every system: what another company's service got through is for
the people of that customer alone. Everybody else is told that there is no such system. Drafting,
yes, take back, take on, not for us and answering are an administrator's or an analyst's. No service
key opens any of it.

**Nothing here starts a scan, changes a finding, writes a plan or moves a decision,** and nothing here is
an authorization. A thread that was taken on opens two tasks beside the usual way, a look for the way
in and a repair plan, and says where each is done."""

from __future__ import annotations

import contextlib
import logging
import uuid as uuids
from collections.abc import Callable, Iterable

from django.contrib.auth import get_user_model
from django.http import Http404
from django.utils import timezone
from rest_framework import exceptions, permissions
from rest_framework.response import Response
from rest_framework.views import APIView

from assurance.models import Deployment, Finding

from . import core as ho
from . import drafts, gate, ours, pairs, results, rows, steps, threads
from .fetch import OWN_REASONS
from .models import Reading, Refusal, Row
from .rooms import in_a_room

logger = logging.getLogger(__name__)

LISTED = 50
REFUSALS_SHOWN = 20
HOW_TO_START = (
    "Nothing was started. Look for the way in as you always do: a scan runs only within an engagement that "
    "covers the system. A repair begins with its plan, on the page of repairs. This handover allows neither, and "
    "closes no finding."
)
CLOSES_NOTHING = "Closed here closes no finding: that stays with the closing gate and an administrator."
NOT_READ_BACK = "it was done, and the thread could not be read back; read it again before the next step"


def _z(at) -> str | None:
    return None if at is None else at.isoformat().replace("+00:00", "Z")


class HandoversView(APIView):
    """What every route of a system here has: the pairs, the results, and the words for a refusal."""

    permission_classes = [permissions.IsAuthenticated]
    dispatch = in_a_room(APIView.dispatch)

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        self.deployment = self._given(kwargs["uuid"])
        if request.method not in ("GET", "HEAD", "OPTIONS") and steps.role_of(request.user) is None:
            raise exceptions.PermissionDenied("This is an administrator's or an analyst's to do.")

    def _given(self, uuid) -> Deployment:
        user, found = self.request.user, Deployment.objects.select_related("engagement").filter(uuid=uuid).first()
        if found is None:
            raise Http404("there is no such system for you")
        if user.is_admin or found.owner_id == user.pk:
            return found
        try:
            named = any(user.get_username() in pair.people for pair in pairs.load().of(found.uuid))
        except pairs.PairsNotRead:
            named = False
        if not named:
            raise Http404("there is no such system for you")
        return found

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response["Cache-Control"] = "no-store"
        return response

    def handle_exception(self, exc):
        if isinstance(exc, steps.Stopped):
            return Response({"detail": str(exc), "stopped": exc.stopped}, status=409)
        if isinstance(exc, steps.NotNow):
            return Response({"detail": str(exc)}, status=409)
        if isinstance(exc, drafts.NotDrafted):
            return Response({"detail": str(exc)}, status=422)
        if isinstance(exc, ho.HandoverError):
            return Response({"detail": str(exc), "code": exc.code}, status=422)
        if isinstance(exc, pairs.PairsNotRead):
            why = "this service could not read which systems it holds in common with the other side"
            return Response({"detail": str(exc) if self.request.user.is_admin else why}, status=503)
        if isinstance(exc, rows.NotWritten):
            raise exc  # the room says it
        return super().handle_exception(exc)

    def said(self, *needed: str, may: tuple[str, ...] = ()) -> dict:
        """The body, with every field of ``needed`` and at most those of ``may``, each a text or a number."""
        body = self.request.data
        if (
            not isinstance(body, dict) or not set(needed) <= set(body) <= {*needed, *may}
            or not all(type(value) in (str, int) for value in body.values())
        ):
            fields = f"{', '.join(needed) or 'none'}; may be left out: {', '.join(may) or 'none'}"
            raise exceptions.ValidationError({"detail": f"the fields are: {fields}"})
        return body

    def ask(self) -> gate.Asked:
        """The stop, for this answer. One that is learned of here is written down at once: a page can be
        the only one who saw it. Where it cannot be written now, the next look does it."""
        asked = gate.ask(self.deployment.pk)
        if rows.after_a_stop(rows.of_stops(self.deployment.pk), asked.stopped, asked.marks):
            with contextlib.suppress(rows.NotWritten), rows.alone():
                asked.write(self.deployment.pk)
        return asked

    def at(self, handover: uuids.UUID) -> steps.At:
        """The one thread of that number, in a pair of this system that is open."""
        number = str(handover)
        named = Row.objects.filter(
            deployment_id=self.deployment.pk, handover=number).values_list("pair", flat=True).first()
        for pair in pairs.load().open_of(self.deployment.uuid):
            if pair.number == named:
                return steps.At(self.deployment, pair, number, self.ask())
        raise Http404("there is no such handover for you")

    def shown(self, at: steps.At) -> dict:
        asked, kept = at.asked.again(self.deployment.pk), results.of(at.pair, self.deployment)
        return {
            "deployment": str(self.deployment.uuid), **_stop(asked),
            "thread": _whole(at.stand(asked, kept), kept, self.may()),
        }

    def after_a_step(self, at: Callable[[], steps.At], code: int) -> Response:
        """The thread after a step that IS written. One that cannot be read back now is no "nothing was
        done": whoever is told that says yes a second time."""
        try:
            return Response(self.shown(at()), status=code)
        except Exception:  # noqa: BLE001 - the step is written, whatever kept it from being read back
            logger.exception("a handover's step was written, and its thread could not be read back")
            return Response({"thread": None, "detail": NOT_READ_BACK}, status=code)

    def may(self) -> bool:
        return steps.role_of(self.request.user) is not None


def _names(found: Iterable[Row]) -> dict[int, str]:
    numbers = {row.by for row in found if row.by is not None}
    return {one.pk: one.get_username() for one in get_user_model().objects.filter(pk__in=numbers)}


def _stop(asked: gate.Asked) -> dict:
    return {"stopped": asked.stopped, "why_nothing_goes": asked.why or None}


def _happened(thread: threads.Thread) -> dict[str, dict[str, Row]]:
    """What happened to each document, by its digest and then by the word."""
    found: dict[str, dict[str, Row]] = {}
    for row in thread.rows:
        if row.about and row.what != Row.DOCUMENT:
            found.setdefault(row.about, {})[row.what] = row
    return found


def _when(row: Row | None, names: dict[int, str]) -> dict | None:
    return None if row is None else {"at": _z(row.at), "by": names.get(row.by)}


def _summary(standing: threads.Standing, may: bool, names: dict[int, str]) -> dict:
    thread, state = standing.thread, standing.state
    draft = None if standing.draft is None else threads.draft_in(standing.draft)
    first = thread.opener or draft
    newest = standing.newest.document if standing.newest else draft or first
    going = state.may_answer
    theirs = any(one.document["from"] == ho.TRYING for one in state.counted)
    work_may = standing.taken_on or not theirs
    work = bool(draft and draft["what"] == ho.CHECKED and not threads.is_plain_no(draft))
    is_open = draft is not None and standing.open and (draft["answers"] is None or going)
    own = [one for one in thread.documents if one.document["from"] == ho.CHECKING]
    last = own[-1] if own else None
    return {
        "handover": thread.number, "pair": thread.pair.number, "system": thread.pair.title, "side": ho.CHECKING,
        "opened_by": first["from"] if first else None, "kind": first["kind"] if first else None,
        "place": first["place"] if first else None, "severity": first["severity"] if first else None,
        #: How well the weak spot is known. Null where the other side opened the thread.
        "strength": first.get("strength") if first else None,
        "opened": ho.sentence(first, threads.NAMES) if first else None,
        "newest": ho.sentence(newest, threads.NAMES) if newest else None,
        "state": state.state, "closed_before": state.closed_before,
        #: What closed still needs. Null while the other side has nothing of the thread.
        "missing": [{"code": code, "says": ho.MISSING[code]} for code in state.closing.missing]
        if state.counted or thread.lost else None,
        #: Both sides' newest words, where they say the opposite of each other, and what would settle it.
        "two_views": None if thread.lost else threads.two_views(state.counted),
        "same_system": standing.system, "whole": not thread.lost,
        "last_at": _z(max(row.at for row in thread.rows if row.pair)),
        #: Of this side's own newest document: who said yes to it, and when the other side fetched it.
        "yes": None if last is None else _yes(last.document, names),
        "fetched": None if last is None else _when(_happened(thread).get(last.digest, {}).get(ho.FETCHED), names),
        #: The finding of ours the thread is about, once one is named.
        "finding": thread.ref or (draft or {}).get("ref"),
        #: What this person may do with it at this moment.
        "may": {
            "hand_over": may and is_open and (not work or work_may),
            "take_back": may and bool(standing.ready),
            "take_on": may and state.may_take_on,
            "not_for_us": may and standing.may_decline,
            "answer": may and going,
            "answer_with_work": may and going and work_may,
        },
    }


def _yes(said: dict, names: dict[int, str]) -> dict:
    # Whose number stands in the other side's yes only the other side can say.
    return {**said["yes"], "name": names.get(said["yes"]["by"]) if said["from"] == ho.CHECKING else None}


def _whole(standing: threads.Standing, kept, may: bool) -> dict:
    thread, names, happened = standing.thread, _names(standing.thread.rows), _happened(standing.thread)
    kept_at = {row.about: row for row in thread.rows if row.what == Row.DOCUMENT}

    def when(digest, what):
        return _when(happened.get(digest, {}).get(what), names)

    def document(one: ho.HandoverVerdict) -> dict:
        said, declined = one.document, happened.get(one.digest, {}).get(ho.DECLINED)
        named = said.get("result")
        return {
            "document": one.digest, "row": kept_at[one.digest].pk, "what": said["what"], "from": said["from"],
            "round": said["round"], "answers": said["answers"], "sentence": ho.sentence(said, threads.NAMES),
            "written_at": said["written_at"], "signature": "holds", "yes": _yes(said, names),
            "came_at": None if said["from"] == ho.CHECKING else _z(kept_at[one.digest].at),
            "fetched": when(one.digest, ho.FETCHED), "taken_back": when(one.digest, ho.WITHDRAWN),
            "taken_on": when(one.digest, ho.TAKEN_ON),
            "not_for_us": None if declined is None else {**_when(declined, names), "why": declined.why},
            "result": None if not named else {**named, "kept_here": named["digest"] in kept},
            #: This side has no library of cases: every name of one is only shown.
            "case_of_our_library": False if said.get("case") else None,
            #: Of a second try that did not get through: whether it was of the plan that is here.
            "plan_here": None if said.get("came_to") != ho.DID_NOT else {
                "same": one.digest not in standing.differs, "why": standing.differs.get(one.digest)},
        }

    draft = standing.draft
    return {
        **_summary(standing, may, names),
        "documents": [document(one) for one in thread.documents],
        "draft": None if draft is None else {
            "draft": draft.pk, "what": threads.draft_in(draft)["what"], "round": threads.draft_in(draft)["round"],
            "sentence": ho.sentence(threads.draft_in(draft), threads.NAMES), "made_at": _z(draft.at),
            "made_by": names.get(draft.by), "rests_on": _rests_on(thread.deployment, threads.draft_in(draft))},
        "how_to_start": HOW_TO_START if standing.taken_on else None,
        "tasks": _tasks(thread) if standing.taken_on else [],
        "closes": CLOSES_NOTHING,
        "original": thread.pair.console,
    }


def _tasks(thread: threads.Thread) -> list[dict]:
    """The two tasks a thread that was taken on opens, and whether this service's own record has each."""
    ref = thread.ref
    planned = ref is not None and ours.has_plan(thread.deployment, ref)
    return [
        {"task": "look_for_the_way_in", "says": "look for the way in, and name the finding", "done": ref is not None},
        {"task": "repair_plan", "says": "record the plan of the repair of that finding", "done": planned},
    ]


def _rests_on(deployment, said: dict) -> dict | None:
    """What a person has to read before a yes and no field of the document says: the finding it is
    about, and what this service's own check of it was."""
    if said.get("ref") is None:
        return None
    found = ours.finding(deployment, said["ref"])
    if found is None:
        return {"finding": said["ref"], "usable": False, "words": ["That finding is no longer on record"]}
    lines = [f"The finding on this service's own record: {found.title}. It reads: {found.get_status_display()}"]
    if said["what"] == ho.CHECKED and said["repair_at"]:
        lines += [
            f"The check of the repair: {ours.own_check(found, drafts.instant(said['repair_at'])).says}",
            "Since when the repair is in place is the word of whoever wrote this draft"]
    return {"finding": said["ref"], "usable": True, "words": [*lines, CLOSES_NOTHING]}


class HandoverListView(HandoversView):
    """``?before=``: the threads of the system, the latest first, a page at a time, and how each of its
    pairs stands."""

    def get(self, request, uuid):
        found, asked, before = pairs.load(), self.ask(), self.before()
        listed = []
        for pair in found.open_of(uuid):
            for number, one in rows.of(self.deployment.pk, pair.number).items():
                if before is None or rows.last_own(one) < before:
                    listed.append((rows.last_own(one), pair, number, one))
        listed.sort(key=lambda one: one[0], reverse=True)
        now, page = timezone.now(), []
        kept = {pair.number: results.of(pair, self.deployment) for pair in found.open_of(uuid)}
        names = _names(row for *_, one in listed[:LISTED] for row in one)
        for _, pair, number, one in listed[:LISTED]:
            thread = threads.read(pair, self.deployment, number, asked.seen(one))
            page.append(_summary(threads.stand(thread, asked, kept[pair.number], now), self.may(), names))
        numbers = [pair.number for pair in found.of(uuid)]
        reading = {one.pair: one for one in Reading.objects.filter(pair__in=numbers, deployment=self.deployment)}
        refused = Refusal.objects.filter(deployment=self.deployment, pair__in=numbers)[:REFUSALS_SHOWN]
        return Response({
            "deployment": str(self.deployment.uuid), "side": ho.CHECKING, "names": threads.NAMES, **_stop(asked),
            "pairs": [self._pair(pair, reading.get(pair.number)) for pair in found.of(uuid)],
            "threads": page, "before": listed[LISTED - 1][0] if len(listed) > LISTED else None,
            "refused": [
                {
                    "pair": one.pair, "at": _z(one.at), "code": one.code,
                    "says": ho.REASONS.get(one.code) or OWN_REASONS.get(one.code), "received": one.received or None,
                } for one in refused],
        })

    def before(self) -> int | None:
        said = self.request.query_params.get("before")
        if said is None:
            return None
        if not (said.isascii() and said.isdigit() and len(said) <= 18):
            raise exceptions.ValidationError({"before": "is the number of a row"})
        return int(said)

    def _pair(self, pair: pairs.Pair, read: Reading | None) -> dict:
        why = pair.closed or None
        if why and not self.request.user.is_admin:
            why = "this pair cannot be used now; an administrator reads why"
        return {
            "pair": pair.number, "system": pair.title, "usable": not pair.closed, "why": why, "original": pair.console,
            #: When the other side was last read to the end, when it was last tried, and why not.
            "read_at": _z(read.read_at) if read else None, "tried_at": _z(read.tried_at) if read else None,
            "why_not_read": (read.why or None) if read else "it was never read",
        }


class HandoverView(HandoversView):
    def get(self, request, uuid, handover):
        return Response(self.shown(self.at(handover)))


class WordsView(HandoversView):
    """``?document=<digest>``, or the draft that stands now: the whole of it in plain words, one line
    each and no field left out. What a person reads before a yes."""

    def get(self, request, uuid, handover):
        at, digest = self.at(handover), request.query_params.get("document")
        standing, draft = at.stand(at.asked, results.of(at.pair, self.deployment)), None
        if digest is None:
            draft = standing.draft
            said = None if draft is None else threads.draft_in(draft)
        else:
            said = next((one.document for one in standing.thread.documents if one.digest == digest), None)
        if said is None:
            raise Http404("there is no such document in this handover")
        return Response({
            "deployment": str(self.deployment.uuid), "handover": at.number, "draft": None if draft is None else draft.pk,
            "document": digest, "words": ho.in_words(said, threads.NAMES),
            "rests_on": None if draft is None else _rests_on(self.deployment, said), "as_it_stands": said,
        })


class OffersView(HandoversView):
    """What a person may draft a handover from, and the closed lists for the choosers."""

    def get(self, request, uuid):
        open_pairs = pairs.load().open_of(uuid)
        named = set()
        for pair in open_pairs:
            for number, one in rows.of(self.deployment.pk, pair.number).items():
                named |= threads.read(pair, self.deployment, number, one).refs()
        found = Finding.objects.filter(
            deployment=self.deployment, last_seen__gt=timezone.now() - ho.MAX_AGE).select_related("scan")
        offered = [one for one in found.prefetch_related("evidence").order_by("-last_seen", "-pk")
                   if drafts.problem(one) is None]
        return Response({
            "deployment": str(self.deployment.uuid),
            "pairs": [{"pair": pair.number, "system": pair.title} for pair in open_pairs],
            "findings": [self._offer(one, open_pairs, str(one.uuid) in named) for one in offered[:LISTED]],
            "finding_count": len(offered), "truncated": len(offered) > LISTED,
            "kinds": ho.WORDS["kind"], "places": ho.WORDS["place"], "way_in": ho.WORDS["way_in"],
            "repair_classes": ho.WORDS["repair_class"], "why_not_tried": ho.WORDS["why"],
        })

    def _offer(self, finding: Finding, open_pairs: list, named: bool) -> dict:
        def fits(pair) -> bool:
            try:
                return bool(drafts.host_of(finding, pair, self.deployment))
            except drafts.NotDrafted:
                return False

        kind, place = ours.kind_of(finding)
        return {
            "finding": str(finding.uuid), "title": finding.title, "severity": finding.severity,
            "strength": ours.strength_of(finding), "source": ours.source_of(finding), "kind": kind, "place": place,
            "last_seen": _z(finding.last_seen), "pairs": [pair.number for pair in open_pairs if fits(pair)],
            "in_a_thread": named,
        }


class DraftsView(HandoversView):
    """``{pair, finding[, kind][, place]}``: a draft that opens a thread."""

    def post(self, request, uuid):
        said = self.said("pair", "finding", may=("kind", "place"))
        pair = next((one for one in pairs.load().open_of(uuid) if one.number == said["pair"]), None)
        finding = ours.finding(self.deployment, str(said["finding"]))
        if pair is None or finding is None:
            raise Http404("there is no such pair, or no such finding of this system")
        document = drafts.opening(pair, self.deployment, finding, said.get("kind"), said.get("place"))
        steps.draft(pair, self.deployment, document, request.user.pk)
        return self.after_a_step(lambda: self.at(uuids.UUID(document["handover"])), 201)


class _Step(HandoversView):
    """One step of a person on one thread. The answer is the thread as it stands after it."""

    def post(self, request, uuid, handover):
        at = self.at(handover)
        code = self.step(at, request.user) or 200
        return self.after_a_step(lambda: at, code)


class HandOverView(_Step):
    """``{draft}``: yes to the draft of that number, whose words the person has read."""

    def step(self, at, person):
        steps.hand_over(at, self.said("draft")["draft"], person, pairs.load().our_key)
        return 201


class TakeBackView(_Step):
    def step(self, at, person):
        steps.take_back(at, self.said("document")["document"], person.pk)


class TakeOnView(_Step):
    """It starts nothing: it writes that this person took the thread on."""

    def step(self, at, person):
        steps.take_on(at, self.said("document")["document"], person.pk)


class NotForUsView(_Step):
    """``{document, why}``, ``why`` of the closed list. The "no" is drafted with it."""

    def step(self, at, person):
        said = self.said("document", "why")
        if said["why"] not in ho.WHY_NOT_TRIED:
            raise ho.HandoverError("unknown_word", "why")
        steps.decline(at, said["document"], said["why"], person.pk)


class AnswerView(_Step):
    """A draft of an answer: ``{way_in}`` alone for ``not_found`` or ``could_not_tell``, or ``{way_in:
    "found"[, finding][, repair_class][, repair_at]}``. It leaves with a yes of its own."""

    def step(self, at, person):
        said = self.said("way_in", may=("finding", "repair_class", "repair_at"))
        way_in, chosen = said["way_in"], {name: value for name, value in said.items() if name != "way_in"}
        if way_in not in ho.WAY_IN:
            raise ho.HandoverError("unknown_word", "way_in")
        if way_in != ho.FOUND and chosen:
            raise exceptions.ValidationError({"detail": "a finding and a repair are named only where way_in is found"})
        if not all(isinstance(value, str) for value in chosen.values()):
            raise exceptions.ValidationError({"detail": "finding, repair_class and repair_at are texts"})

        def make(standing):
            if way_in != ho.FOUND:
                return drafts.plain_no(standing.newest, way_in)
            return drafts.answer(standing.thread, standing.newest, chosen, timezone.now())

        steps.draft_answer(at, person.pk, make, chosen)
        return 201
