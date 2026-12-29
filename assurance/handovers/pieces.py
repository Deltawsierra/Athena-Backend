"""What one try showed, in a few words: the pieces the lessons are counted from
(:mod:`assurance.handovers.lessons`).

A piece says of what kind a weak spot was and where, and one of two things: which check of this service
saw it, and whether the other side did get through; or of which class its repair was, and whether that
held at the second try. **Every word of it is of a closed list** of ``mythos_core.handover``. No text of
a finding is read here, no name of a case goes in, and nothing a customer or an agent wrote.

**Which tries.** Only one whose scan result is signed by the other side's engine and says the same.

* **A check** is counted by the first tries of a weak spot this service handed over, from before a repair
  was in place. Threads the other side opened are left out: each of them is there because something got
  through, so counting them would teach that everything does.
* **A repair** is counted by the tries after it was in place, of either kind of thread. That it held counts
  only under the plan that is on record here (:func:`assurance.handovers.ours.plan_differs`).
* A try that could not tell counts for neither.

They are made by the run that fetches (:func:`assurance.handovers.fetch.fetch`), each once. What came before
this was built is met by the same run. Nothing here changes a finding, a plan or what this service
learned inside one customer."""

from __future__ import annotations

from collections.abc import Iterator, Mapping

from mythos_core import outcome

from . import core as ho
from . import drafts, ours, results, rows, threads
from .models import Piece
from .pairs import Pair

#: The checks of this service that see a weak spot, in the order in which they are proposed as shipped.
#: The words are of ``ho.SOURCES``; the one left out there is no check but somebody's word.
CHECKS = ("scanner", "permission", "route")
#: A class that says of a repair only that it is of none of the others.
_ANOTHER_CLASS = "another_class"


def make(deployment, pair: Pair) -> int:
    """Write the pieces of ``pair`` that are not there yet, and how many."""
    kept, made = results.of(pair, deployment), 0
    if not kept:
        return 0
    with rows.alone():
        held = set(Piece.objects.filter(deployment_id=deployment.pk).values_list("result", "kind", "place", "name"))
        for number, found in rows.of(deployment.pk, pair.number).items():
            for piece in _of(threads.read(pair, deployment, number, found), kept):
                words = (piece.result, piece.kind, piece.place, piece.name)
                if words not in held:
                    held.add(words)
                    piece.save()
                    made += 1
    return made


def _of(thread: threads.Thread, kept: Mapping[str, results.Kept]) -> Iterator[Piece]:
    opener = thread.opener
    if thread.lost or opener is None or opener["kind"] == ho.NOT_KNOWN:
        return
    signed, repair = threads._of_its_system(thread, kept), None
    for one in thread.counted:
        said = one.document
        if said["what"] == ho.CHECKED and said["repair"] == ho.IN_PLACE:
            repair = said
        result = signed.get(said["result"]["digest"]) if said["what"] == ho.TRIED and said["result"] else None
        if result is None or not _agrees(said, result):
            continue
        name, worked = _first_try(opener, said) if repair is None else _second_try(thread, repair, said)
        if name is not None and worked is not None:
            yield Piece(
                deployment_id=thread.deployment.pk, pair=thread.pair.number, document=one.digest, result=result.digest,
                kind=opener["kind"], place=opener["place"], name=name, worked=worked)


def _first_try(opener: dict, said: dict) -> tuple[str | None, bool | None]:
    name = opener.get("source")
    return (name if name in CHECKS else None), _got_through(said)


def _second_try(thread: threads.Thread, repair: dict, said: dict) -> tuple[str | None, bool | None]:
    after = drafts.instant(said["tried_at"]) - drafts.instant(repair["repair_at"]) > ho.CLOCK_MAY_BE_OFF
    through = _got_through(said)
    if not after or through is None or repair["repair_class"] == _ANOTHER_CLASS:
        return None, None
    if not through and ours.plan_differs(thread.deployment, thread.ref, said):
        return None, None
    return repair["repair_class"], not through


def _got_through(said: dict) -> bool | None:
    """Whether the other side got through, or None where it could not tell."""
    return {ho.GOT_THROUGH: True, ho.DID_NOT: False}.get(said["came_to"])


def _agrees(said: dict, result: ho.SignedResult) -> bool:
    """Whether the signed result says of each case what the document does."""
    words = {outcome.VIOLATED: ho.GOT_THROUGH, outcome.HELD: ho.DID_NOT}
    told = {name: word for name, word in said["cases"].items() if word in (ho.GOT_THROUGH, ho.DID_NOT)}
    return result.scan == said["result"]["scan"] and all(
        words.get(result.cases.get(name)) == word for name, word in told.items())
