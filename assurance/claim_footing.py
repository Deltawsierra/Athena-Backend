"""A claim is narrowed or withdrawn when what it ran on changes, and a correction reaches
every claim derived from it (item 48).

A derivation records it by itself for the claim that says what serves
(:func:`note_derived`); whoever makes another claim on a route records it
(:func:`record_footing`).

A claim version is made on something: the served route of each component it ran on
(the model, its revision, the adapter and the rest of
:data:`assurance.served_route.ROUTE_FIELDS`), and the claims it was derived from. Its
footing (:class:`~assurance.models.ClaimFooting`, append-only) records both. Every read
compares it with what serves now and with the claims it rests on, and says how the claim
stands (:func:`standings_of`), never stored and never written back to the claim:

- ``current``    -- every component it ran on serves the same route, nothing else serves,
  and nothing it rests on moved;
- ``narrowed``   -- some component it ran on still serves the same route and another does
  not (or a component it never ran on serves now): it holds for those it ran on only
  (``narrowed_to``). Also a claim that rests on a narrowed one;
- ``withdrawn``  -- no component it ran on serves the route it ran on; or a person
  revoked it; or it rests, directly or through other claims, on one that is superseded
  or withdrawn (``mythos_core.provenance.rests_on_superseded``: a superseded claim
  supports nothing, and a correction reaches everything built on what it corrects,
  until it is corrected in turn); or it rests on a claim nobody can find (unknown is
  never current);
- ``superseded`` -- a later version replaced it. Kept and readable, marked superseded,
  never deleted.

A withdrawn or superseded claim never counts in a figure (:func:`counted`), the release
decision's supporting claims included (:func:`assurance.decision.claim_decision_signal`
reads each current claim's footing inside the claims statement it already runs:
:func:`with_footing`). A claim with no footing reads as it always did. Nothing here
writes a claim or locks one. A claim's revoke or contradict (a stop) is applied before
the decision it moves is recomputed, and a footing that recompute cannot read fails the
recompute alone: the stop lands and the decision is held.
"""

from __future__ import annotations

import re

from mythos_core import provenance

CURRENT = "current"
NARROWED = "narrowed"
WITHDRAWN = "withdrawn"
SUPERSEDED = "superseded"
STANDINGS = (CURRENT, NARROWED, WITHDRAWN, SUPERSEDED)

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
#: The most claims one claim rests on, and the most components it ran on.
MAX_RESTS_ON = 64
MAX_RAN_ON = 256


class FootingRefused(ValueError):
    """A footing that cannot be recorded. ``errors`` maps each field to why."""

    def __init__(self, errors: dict):
        self.errors = dict(errors)
        super().__init__("; ".join(f"{k}: {v}" for k, v in self.errors.items()))


class FootingUnreadable(ValueError):
    """A stored footing that is not one: read, it fails the reading."""


class FootingIsAppendOnly(ValueError):
    """An edit or a delete of a recorded footing. A change is a new row."""


def validate(*, claim_uuid, ran_on, rests_on) -> None:
    """Refuse a footing that is not one, naming every field that is wrong. ``rests_on``
    is the core's (``provenance.check_rests_on``): names, each once, never the claim."""
    errors = {}
    if not isinstance(ran_on, dict) or len(ran_on) > MAX_RAN_ON or not all(
        isinstance(k, str) and _UUID.fullmatch(k) and isinstance(v, str) and _FINGERPRINT.fullmatch(v)
        for k, v in ran_on.items()
    ):
        errors["ran_on"] = "each component's uuid to its route fingerprint (64 hex)"
    if not isinstance(rests_on, list) or len(rests_on) > MAX_RESTS_ON or not all(
        isinstance(one, str) and _UUID.fullmatch(one) for one in rests_on
    ):
        errors["rests_on"] = f"a list of at most {MAX_RESTS_ON} claim uuids"
    else:
        try:
            provenance.check_rests_on(claim_uuid, rests_on)
        except provenance.ProvenanceError as exc:
            errors["rests_on"] = exc.code
    if errors:
        raise FootingRefused(errors)


# ------------------------------------------------------------------ recording


def routes_now(deployment) -> dict:
    """Each serving component's uuid to the route it serves now (the per-component
    fingerprint :mod:`assurance.served_route` computes). One query."""
    from .served_route import route_fingerprint, served_route, serves_inference

    return {
        str(asset.uuid): route_fingerprint(served_route(asset))
        for asset in deployment.assets.select_related("provider")
        if serves_inference(asset)
    }


def _before_write() -> None:
    """Nothing: the instant between what :func:`record_footing` read and its write, named
    so a test can land a correction there."""


def record_footing(claim, *, rests_on=(), ran_on=None, by=None, now=None):
    """Record what ``claim`` ran on -- every component serving now and its route, unless
    ``ran_on`` names them -- and the claims it was derived from (``rests_on``: claim
    versions of its own deployment). Refused (:class:`FootingRefused`) with nothing
    recorded when a claim it names is another deployment's. A claim it rests on that is
    corrected while this is written is caught by every read after it: the standing is
    read from the record, never from what this saw. Locks nothing."""
    from django.utils import timezone

    from .models import AssuranceClaim, ClaimFooting

    names = [str(getattr(one, "uuid", one)) for one in rests_on]
    known = set(
        str(u) for u in AssuranceClaim.objects.filter(deployment_id=claim.deployment_id, uuid__in=[
            n for n in names if _UUID.fullmatch(n)
        ]).values_list("uuid", flat=True)
    )
    if any(n not in known for n in names if _UUID.fullmatch(n)):
        raise FootingRefused({"rests_on": "each claim rested on is a claim of this deployment"})
    ran_on = routes_now(claim.deployment) if ran_on is None else dict(ran_on)
    _before_write()
    return ClaimFooting.objects.create(
        claim=claim, deployment_id=claim.deployment_id, ran_on=ran_on, rests_on=names, recorded_by=by,
        recorded_at=now or timezone.now(),
    )


#: The claims a derivation binds to the routes that serve: the bill of materials, which is
#: the claim that says what serves. The other derived claims read no route
#: (``assurance.fingerprint.CLAIM_INPUTS``): their inputs bind them, and a change of a route
#: opens neither of them.
DERIVED_ON_ROUTES = frozenset({"ai_bom"})


def note_derived(claim, serving: dict, last, *, now) -> None:
    """Record what ``claim``, just derived, was derived on: the components serving then and
    each one's route (``serving``), where it is one of :data:`DERIVED_ON_ROUTES` and its
    ``last`` footing says something else. The claims it rests on stay as they were. A
    system of more components than one footing holds gets none, and its claim is bound by
    its inputs alone, as it was before. Runs in the derivation's own transaction."""
    from .models import ClaimFooting

    if claim.claim_type not in DERIVED_ON_ROUTES or len(serving) > MAX_RAN_ON:
        return
    if last is not None and last.ran_on == serving:
        return
    ClaimFooting.objects.create(
        claim=claim, deployment_id=claim.deployment_id, ran_on=dict(serving),
        rests_on=[] if last is None else list(last.rests_on), recorded_at=now)


def latest_of(claims) -> dict:
    """The latest footing of each of ``claims``, by the claim's pk. One query."""
    from .models import ClaimFooting

    rows = ClaimFooting.objects.filter(claim_id__in=[claim.pk for claim in claims]).order_by("recorded_at", "id")
    return {row.claim_id: row for row in rows}


# ------------------------------------------------------------------ the reads


def routes_of(assets) -> dict:
    """Each serving component of ``assets`` (its uuid) to the route it serves. Pure: the
    providers are read off the rows as given."""
    from .served_route import route_fingerprint, served_route, serves_inference

    return {str(a.uuid): route_fingerprint(served_route(a)) for a in assets if serves_inference(a)}


def serving_of(deployment) -> dict:
    """:func:`routes_of` the deployment's components: the prefetched ones when a reading
    holds the graph (a recompute does), else one query with their providers."""
    cached = getattr(deployment, "_prefetched_objects_cache", {}).get("assets")
    return routes_of(cached if cached is not None else deployment.assets.select_related("provider"))


def footings_of(deployment) -> dict:
    """Each claim version's latest footing, by the claim's pk. One query."""
    from .models import ClaimFooting

    latest: dict = {}
    for row in ClaimFooting.objects.filter(deployment_id=deployment.pk).order_by("recorded_at", "id"):
        latest[row.claim_id] = row
    return latest


class _Footing:
    """A footing as read beside its claim (:func:`with_footing`): what it ran on and
    what it rests on."""

    __slots__ = ("ran_on", "rests_on")

    def __init__(self, ran_on, rests_on):
        # A footing of another shape is no footing anybody wrote through ``validate``:
        # it cannot be read, and is never read as none (unknown is never current). The
        # reader that meets it fails, as on a table it cannot read.
        if not isinstance(ran_on, dict) or not isinstance(rests_on, list):
            raise FootingUnreadable("a claim's footing cannot be read")
        self.ran_on, self.rests_on = ran_on, rests_on


def with_footing(claims):
    """``claims`` (a queryset of claim versions) with each one's latest footing read in
    the same statement, as two subqueries: no statement more than the claims' own."""
    from django.db.models import JSONField, OuterRef, Subquery

    from .models import ClaimFooting

    latest = ClaimFooting.objects.filter(claim_id=OuterRef("pk")).order_by("-recorded_at", "-id")
    return claims.annotate(
        footing_ran_on=Subquery(latest.values("ran_on")[:1], output_field=JSONField()),
        footing_rests_on=Subquery(latest.values("rests_on")[:1], output_field=JSONField()),
    )


def footings_read(claims) -> dict:
    """The footings :func:`with_footing` read beside ``claims``, by the claim's pk, for
    :func:`standings_from`. A claim with none has none here."""
    out = {}
    for claim in claims:
        ran_on, rests_on = getattr(claim, "footing_ran_on", None), getattr(claim, "footing_rests_on", None)
        if ran_on is not None or rests_on is not None:
            out[claim.pk] = _Footing(ran_on, rests_on)
    return out


def _own(claim, footing, serving: dict) -> dict:
    """How ``claim`` stands on its own: by its version, a person's revoke, and the
    routes it ran on against ``serving`` (each component's route now)."""
    from .models import AssuranceClaim

    if claim.status == AssuranceClaim.ClaimStatus.SUPERSEDED or claim.valid_to is not None:
        return {"standing": SUPERSEDED, "reasons": ["superseded"], "narrowed_to": None}
    if claim.status == AssuranceClaim.ClaimStatus.REVOKED:
        return {"standing": WITHDRAWN, "reasons": ["revoked"], "narrowed_to": None}
    if footing is None or not footing.ran_on:
        return {"standing": CURRENT, "reasons": [], "narrowed_to": None}
    still = sorted(asset for asset, route in footing.ran_on.items() if serving.get(asset) == route)
    moved = sorted(asset for asset in footing.ran_on if asset not in still)
    added = sorted(asset for asset in serving if asset not in footing.ran_on)
    if not still:
        return {"standing": WITHDRAWN, "reasons": [f"route_changed:{a}" for a in moved], "narrowed_to": []}
    if moved or added:
        reasons = [*(f"route_changed:{a}" for a in moved), *(f"not_run_on:{a}" for a in added)]
        return {"standing": NARROWED, "reasons": reasons, "narrowed_to": still}
    return {"standing": CURRENT, "reasons": [], "narrowed_to": None}


def standings_from(claims, footings: dict, serving: dict) -> dict:
    """How each of ``claims`` stands (its uuid to ``{standing, reasons, narrowed_to,
    rests_on}``), from their ``footings`` (:func:`footings_of`) and the routes serving
    now. Pure: no query.

    A claim it rests on that is not among ``claims`` -- a version superseded since, a
    revoked one, or one nobody can find -- supports nothing: the claim resting on it,
    directly or through others, is withdrawn (the core's ``rests_on_superseded``), as it
    is on a superseded or withdrawn one among them; on a narrowed one, narrowed. A cycle
    is withdrawn: unknown is never current."""
    own = {str(c.uuid): _own(c, footings.get(c.pk), serving) for c in claims}
    graph = {str(c.uuid): list(footings[c.pk].rests_on) if c.pk in footings else [] for c in claims}
    outside = {name for names in graph.values() for name in names if name not in graph}
    graph.update({name: [] for name in outside})
    gone = outside | {ref for ref, read in own.items() if read["standing"] in (SUPERSEDED, WITHDRAWN)}
    narrowed = {ref for ref, read in own.items() if read["standing"] == NARROWED}
    out = {}
    for ref, read in own.items():
        read = {**read, "rests_on": graph[ref]}
        if read["standing"] == SUPERSEDED or not graph[ref]:
            out[ref] = read
            continue
        try:
            below_gone = provenance.rests_on_superseded(ref, graph, gone)
            below_narrowed = provenance.rests_on_superseded(ref, graph, narrowed)
        except provenance.ProvenanceError as exc:
            out[ref] = {**read, "standing": WITHDRAWN, "reasons": [*read["reasons"], f"rests_on_{exc.code}"]}
            continue
        if below_gone:
            read = {**read, "standing": WITHDRAWN, "reasons": [*read["reasons"], *(f"rests_on:{g}" for g in below_gone)]}
        elif below_narrowed and read["standing"] == CURRENT:
            read = {
                **read, "standing": NARROWED, "reasons": [*(f"rests_on_narrowed:{n}" for n in below_narrowed)],
                "narrowed_to": None,
            }
        out[ref] = read
    return out


def standings_of(deployment, *, serving=None) -> dict:
    """Every claim version of ``deployment`` (its uuid) to how it stands now
    (:func:`standings_from`). Three queries; pure reads."""
    from .models import AssuranceClaim

    serving = routes_now(deployment) if serving is None else serving
    return standings_from(list(AssuranceClaim.objects.filter(deployment=deployment)), footings_of(deployment), serving)


def counted(claims, standings) -> list:
    """The ``claims`` a figure may count: none withdrawn or superseded. A claim with no
    reading in ``standings`` is not counted (unknown is never current)."""
    return [
        claim for claim in claims
        if standings.get(str(claim.uuid), {}).get("standing") in (CURRENT, NARROWED)
    ]
