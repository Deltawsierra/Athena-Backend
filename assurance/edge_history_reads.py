"""The graph's edge history, served read-only to the person: what one deployment could
reach as of an instant, and every recorded change of one edge.

:class:`assurance.models.AuthorityEdgeVersion` (:mod:`assurance.edge_history`) keeps,
append-only, every piece of graph state an authority chain's ``through_identity``,
``performs`` and reach are read against as of dispatch. Only the chain rule read it.
Two functions here build one bounded page of it each, for a GET on
:class:`assurance.views.DeploymentViewSet`:

- :func:`edges_at`: every edge in force at one instant -- for each edge, the last
  recorded change at or before it, when that change put the edge in force -- with the
  row it rests on and the names its nodes had then;
- :func:`edge_changes`: every recorded change of one edge, oldest first.

The view resolves the deployment through its own scoped queryset before calling in, so
these reads have the same authentication, the same per-deployment authorization and the
same answer for a deployment the person cannot read as the authority reads beside them.

READ ONLY. Nothing here writes, locks, queues or caches, and nothing opens a
transaction: no stop, pause, revoke or scan Stop can wait on any of it.

NOTHING GUESSED. A node is named only by the ``component`` row in force for it at the
instant (its kind and name, as the history recorded them); a node with no such row is
served with ``kind`` and ``name`` ``None``, never a name looked up elsewhere or now. A
row whose recorded target cannot be read is served with ``target`` ``None`` and
``unreadable`` saying so, and counted; it is never dropped.

AN UNKNOWN STAYS UNKNOWN. A deployment whose history never began answers ``begun``
``None`` and ``edges`` ``None``, and so does an instant before the history began
(``covered`` false): nothing records which edges were in force then, which is not the
same as none being in force.
"""

from __future__ import annotations

import json
import re
from datetime import datetime

from django.db.models import Exists, Min, OuterRef, Q

from .edge_history import BEGUN
from .models import AuthorityEdgeVersion

#: How many edges or changes one page holds, the rest from ``?offset=``.
PAGE_SIZE = 500

#: The kinds whose target is a component uuid.
NODE_KINDS = frozenset({"identity", "invokes", "reach", "inferred"})
#: The kinds whose target is a gap: its reference and reasons, as JSON.
GAP_KINDS = frozenset({"identity_gap", "tool_gap"})
#: The kinds a change read names an edge by: every recorded kind but ``begun``.
EDGE_KINDS = tuple(k for k in AuthorityEdgeVersion.KINDS if k != BEGUN)

#: A full ISO-8601 instant: a date, a time to the second (a fraction allowed) and an
#: offset, ``Z`` or ``+hh:mm``. Nothing shorter is an instant.
_INSTANT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})")
#: The longest ``?source=`` a change read takes: the column's own length.
_SOURCE_MAX = 64

_UNREADABLE = "the recorded target of this row could not be read, so it is not shown"


class Refused(ValueError):
    """A request these reads cannot answer. ``body`` is the ``400`` it is told: a code
    and a plain sentence, as the chain-outcome read refuses one."""

    def __init__(self, code: str, error: str):
        self.code = code
        self.body = {"error": error, "code": code}
        super().__init__(error)


def _one(query_params, name: str) -> str:
    values = query_params.getlist(name)
    if not values:
        raise Refused(f"{name}_missing", f"?{name}= is required. Send it once and ask again.")
    if len(values) > 1:
        raise Refused(f"{name}_repeated", f"?{name}= was sent {len(values)} times. Send it once and ask again.")
    return values[0]


def requested_instant(query_params) -> datetime:
    """``?at=``: exactly one value, a full ISO-8601 instant with an offset."""
    raw = _one(query_params, "at")
    instant = None
    if _INSTANT.fullmatch(raw):
        try:
            instant = datetime.fromisoformat(raw)
        except ValueError:
            instant = None
    if instant is None or instant.utcoffset() is None:
        raise Refused(
            "at_not_an_instant",
            f"?at= must be a full ISO-8601 instant with an offset, such as 2026-11-02T10:00:00Z, not {raw[:40]!r}.",
        )
    return instant


def requested_edge(query_params) -> tuple[str, str, str]:
    """``?kind=``, ``?source=`` and ``?target=``, each exactly once: a recorded edge
    kind, a source of at most the column's length, and the target as recorded (empty
    for a ``declares`` row)."""
    kind, source, target = (_one(query_params, name) for name in ("kind", "source", "target"))
    if kind not in EDGE_KINDS:
        raise Refused("kind_not_an_edge_kind", f"?kind= must be one of {list(EDGE_KINDS)}, not {kind[:40]!r}.")
    if not 0 < len(source) <= _SOURCE_MAX:
        raise Refused("source_not_a_source", f"?source= must be 1 to {_SOURCE_MAX} characters.")
    return kind, source, target


def begun(deployment):
    """From when the edge history covers ``deployment``; ``None``: it never began."""
    return AuthorityEdgeVersion.objects.filter(deployment=deployment, kind=BEGUN).aggregate(at=Min("noticed_at"))["at"]


def _in_force_at(rows, instant: datetime):
    """Of ``rows``, the last recorded change of each edge at or before ``instant`` --
    in ``(noticed_at, id)`` order, the order the rule reads the history in -- when it
    put the edge in force."""
    later = AuthorityEdgeVersion.objects.filter(
        deployment_id=OuterRef("deployment_id"),
        kind=OuterRef("kind"),
        source=OuterRef("source"),
        target=OuterRef("target"),
        noticed_at__lte=instant,
    ).filter(Q(noticed_at__gt=OuterRef("noticed_at")) | Q(noticed_at=OuterRef("noticed_at"), id__gt=OuterRef("id")))
    return rows.filter(noticed_at__lte=instant).exclude(Exists(later)).filter(in_force=True)


def _naming(target: str):
    """``(kind, identifier, name)`` of a ``component`` row's target, or ``None``."""
    try:
        kind, identifier, name = json.loads(target)
    except (TypeError, ValueError):
        return None
    if not all(isinstance(part, str) for part in (kind, identifier, name)):
        return None
    return kind, identifier, name


def _gap(target: str):
    """``{"reference", "reasons"}`` of a gap row's target, or ``None``."""
    try:
        reference, reasons = json.loads(target)
    except (TypeError, ValueError):
        return None
    if not isinstance(reference, str) or not isinstance(reasons, list) or not all(isinstance(r, str) for r in reasons):
        return None
    return {"reference": reference, "reasons": reasons}


def _names_at(deployment, uuids, instant: datetime) -> dict[str, tuple[str, str] | None]:
    """``uuid -> (kind, name)`` from the ``component`` row in force for it at
    ``instant``; ``None`` where more than one reading naming is in force. A uuid with no
    readable row in force is absent."""
    found: dict[str, list] = {}
    rows = _in_force_at(
        AuthorityEdgeVersion.objects.filter(deployment=deployment, kind="component", source__in=sorted(uuids)),
        instant,
    ).values_list("source", "target")
    for source, target in rows:
        naming = _naming(target)
        if naming is not None:
            found.setdefault(source, []).append(naming)
    return {uuid: (n[0][0], n[0][2]) if len(n) == 1 else None for uuid, n in found.items()}


def _node(uuid: str, names) -> dict:
    named = names.get(uuid)
    return {"uuid": uuid, "kind": named[0] if named else None, "name": named[1] if named else None}


def _target(row, names) -> tuple[dict | None, bool]:
    """What one row's target is, as served, and whether it could be read."""
    if row.kind in NODE_KINDS:
        return _node(row.target, names), True
    if row.kind in GAP_KINDS:
        gap = _gap(row.target)
        return ({"gap": gap}, True) if gap is not None else (None, False)
    if row.kind == "action":
        return {"permission": row.target}, True
    if row.kind == "component":
        naming = _naming(row.target)
        if naming is None:
            return None, False
        return {"component": {"kind": naming[0], "identifier": naming[1], "name": naming[2]}}, True
    # ``declares``: the component declares its permissions; the row has no target.
    return None, True


def _envelope(key: str, items, total, offset: int, page_size: int) -> dict:
    returned = len(items) if items is not None else 0
    truncated = total is not None and offset + returned < total
    return {
        key: items,
        "returned": returned,
        "total": total,
        "truncated": truncated,
        "page_size": page_size,
        "offset": offset,
        "next_offset": offset + returned if truncated else None,
    }


def edges_at(deployment, instant: datetime, *, offset: int, page_size: int = PAGE_SIZE) -> dict:
    """Every edge of ``deployment`` in force at ``instant``, in the order the rows that
    put them in force were noticed (``noticed_at``, ``id``): each with the row it rests
    on (``record``), its kind, its source and target, and from when it was in force.

    Four queries at most: when the history began, the count, the page and the names
    of the page's nodes. One when it never began or begins after ``instant``."""
    start = begun(deployment)
    covered = start is not None and start <= instant
    head = {"deployment": str(deployment.uuid), "at": instant, "begun": start, "covered": covered}
    if not covered:
        return {**head, **_envelope("edges", None, None, offset, page_size), "unreadable": 0}
    rows = _in_force_at(
        AuthorityEdgeVersion.objects.filter(deployment=deployment).exclude(kind=BEGUN), instant
    ).order_by("noticed_at", "id")
    total = rows.count()
    page = list(rows[offset : offset + page_size])
    uuids = {row.source for row in page} | {row.target for row in page if row.kind in NODE_KINDS}
    names = _names_at(deployment, uuids, instant) if uuids else {}
    edges, unreadable = [], 0
    for row in page:
        target, readable = _target(row, names)
        edge = {
            "record": str(row.id),
            "kind": row.kind,
            "source": _node(row.source, names),
            "target": target,
            "in_force_from": row.noticed_at,
            "noticed_at": row.noticed_at,
        }
        if not readable:
            edge["unreadable"] = _UNREADABLE
            unreadable += 1
        edges.append(edge)
    return {**head, **_envelope("edges", edges, total, offset, page_size), "unreadable": unreadable}


def edge_changes(deployment, kind: str, source: str, target: str, *, offset: int, page_size: int = PAGE_SIZE) -> dict:
    """Every recorded change of one edge of ``deployment``, oldest first
    (``noticed_at``, ``id``): the row (``record``), whether it put the edge in force or
    took it out, and when the platform noticed. ``changes`` is ``None`` only when the
    history never began and holds no row of this edge: nothing was ever recorded.

    Three queries: when the history began, the count and the page."""
    start = begun(deployment)
    rows = AuthorityEdgeVersion.objects.filter(deployment=deployment, kind=kind, source=source, target=target).order_by(
        "noticed_at", "id"
    )
    total = rows.count()
    head = {"deployment": str(deployment.uuid), "kind": kind, "source": source, "target": target, "begun": start}
    if start is None and total == 0:
        return {**head, **_envelope("changes", None, None, offset, page_size)}
    changes = [
        {"record": str(row.id), "in_force": row.in_force, "noticed_at": row.noticed_at}
        for row in rows[offset : offset + page_size]
    ]
    return {**head, **_envelope("changes", changes, total, offset, page_size)}


__all__ = ["PAGE_SIZE", "Refused", "edge_changes", "edges_at", "requested_edge", "requested_instant"]
