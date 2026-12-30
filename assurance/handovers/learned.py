"""What the console reads of the lessons (:mod:`assurance.handovers.lessons`), and what an administrator
does with them.

* ``GET /api/handovers/learned/``: the lessons as counts in steps, what is held, whether the learned order
  helped. ``POST hold/`` and ``POST count-again/`` beside it: one lesson, or all of them, with a reason.
* ``GET deployments/<uuid>/proposed/?kind=&place=``: the order in which this service's checks and the classes
  of repair are proposed. Nothing here starts one, writes a plan or changes a finding.
* ``GET deployments/<uuid>/learned/``: that system's own tries, exact, and whether its customer's contract lets
  them count for others. ``POST allow/`` and ``POST take-back/`` beside it.

Lessons and orders are for administrators and analysts. A system's own tries are read by whoever is given
the system, as its handovers are. Only an administrator writes here."""

from __future__ import annotations

import re

from rest_framework import exceptions
from rest_framework.response import Response
from rest_framework.views import APIView

from . import lessons, pairs, steps
from .models import LessonNote
from .views import HandoversView, _names, _z

#: The number or the name of a contract. No blank fits in, so that no sentence does.
CONTRACT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,63}")


class _OfAnalysts(HandoversView):
    """Reads for administrators and analysts, and writes for administrators."""

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        self._held_to_its_role(request)

    @staticmethod
    def _held_to_its_role(request):
        if request.method in ("GET", "HEAD", "OPTIONS"):
            if steps.role_of(request.user) is None:
                raise exceptions.PermissionDenied("This is for an administrator or an analyst.")
        elif not request.user.is_admin:
            raise exceptions.PermissionDenied("This is an administrator's to do.")


class LearnedView(_OfAnalysts):
    def initial(self, request, *args, **kwargs):
        # Of no one system: none is looked up, and nothing here names one.
        APIView.initial(self, request, *args, **kwargs)
        self._held_to_its_role(request)

    def get(self, request):
        return Response(_learned(request.user))


def _learned(person) -> dict:
    learned = lessons.read()
    names = _names(learned.notes)
    return {
        "lessons": [lessons.as_shown(one) for one in learned.lessons()],
        "why_nothing_learned": learned.why or None,
        "what_to_do": (learned.detail or None) if person.is_admin else None,
        "learned_again_from": _z(learned.until), "counted_up_to": _z(learned.month),
        "all_held": learned.all_held,
        "held": [
            {
                "kind": note.kind or None, "place": note.place or None, "name": note.name or None, "at": _z(note.at),
                "by": names.get(note.by), "reason": note.reason,
            } for note in learned.notes],
        "helped": lessons.helped(learned),
        "changes": "The order in which checks and classes of repair are proposed, and nothing else.",
    }


class _Note(LearnedView):
    """``{reason}`` for all the lessons, ``{reason, kind, place, name}`` for one."""

    http_method_names = ["post", "options"]
    hold: bool

    def post(self, request):
        said = self.said("reason", may=("kind", "place", "name"))
        words = tuple(said.get(word, "") for word in ("kind", "place", "name"))
        reason = said["reason"].strip() if isinstance(said["reason"], str) else ""
        if len(said) not in (1, 4) or (len(said) == 4 and not all(words)):
            return Response({"detail": "one lesson is kind, place and name; all is none of them"}, status=422)
        if not 1 <= len(reason) <= LessonNote._meta.get_field("reason").max_length:
            return Response({"detail": "a reason has 1 to 300 letters"}, status=422)
        lessons.note(words, reason, request.user.pk, hold=self.hold)
        return Response(_learned(request.user), status=201)


class HoldLessonView(_Note):
    hold = True


class CountLessonAgainView(_Note):
    hold = False


class ProposedView(_OfAnalysts):
    def get(self, request, uuid):
        kind, place = (request.query_params.get(word, "not_known") for word in ("kind", "place"))
        return Response({"deployment": str(self.deployment.uuid), **lessons.proposed(kind, place)})


class SystemLearnedView(HandoversView):
    def get(self, request, uuid):
        return Response(self.shown_of_the_system())

    def shown_of_the_system(self) -> dict:
        yes, found = lessons.standing_yes(self.deployment), {}
        for pair in pairs.load().open_of(self.deployment.uuid):
            for one in lessons.of_system(pair, self.deployment):
                found.setdefault((one.piece.kind, one.piece.place, one.piece.name), []).append(one.piece.worked)
        return {
            "deployment": str(self.deployment.uuid),
            "allowed": None if yes is None else {
                "contract": yes.contract, "at": _z(yes.at), "by": _names([yes]).get(yes.by),
                "counts_from": _z(lessons.next_month(yes.at))},
            "own": [
                {"kind": kind, "place": place, "name": name, "tries": len(came), "borne_out": came.count(True)}
                for (kind, place, name), came in sorted(found.items())],
            "says": "These tries are of this system alone. They count for others only while its customer's recorded "
            "contract allows learning, and then only together with those of at least two more customers.",
        }


class _Yes(SystemLearnedView):
    http_method_names = ["post", "options"]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if request.method == "POST" and not request.user.is_admin:
            raise exceptions.PermissionDenied("This is an administrator's to do.")


class AllowLearningView(_Yes):
    """``{contract}``: its number or its name, and nothing out of it. For every system of the customer."""

    def post(self, request, uuid):
        contract = self.said("contract")["contract"]
        if not isinstance(contract, str) or not CONTRACT.fullmatch(contract):
            why = "a contract is named by its number or its name, without a blank: up to 64 letters"
            return Response({"detail": why}, status=422)
        lessons.allow(self.deployment, contract, request.user.pk)
        return Response(self.shown_of_the_system(), status=201)


class TakeLearningBackView(_Yes):
    """``{}``: the yes ends, and the next reading is without this customer."""

    def post(self, request, uuid):
        self.said()
        lessons.take_back(self.deployment, request.user.pk)
        return Response(self.shown_of_the_system(), status=201)
