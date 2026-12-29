"""What each outside system may be sent, as a customer writes it down.

:func:`record` is the only writer of :class:`DestinationsEntry`. An entry lists destinations, each
as ``mythos_core.data_policy`` reads one: its name, the classes of data it may take, and for each
field ``take`` or ``remove``. A change is the next version, with why; there is no way back to
having none, and an entry with no destination holds everything.

:func:`serve` shows it with what a person needs to write one: the records this service sends
out, each with its class and its fields, and the systems this deployment is connected to by the
name the rule has to use. It says plainly where none is written, and what the rule does not
cover. Whether something is sent is :mod:`assurance.where_data_goes`'s to answer.
"""

from __future__ import annotations

from django.utils import timezone
from mythos_core import data_policy

from assurance import where_data_goes

from . import versions
from .models import DestinationsEntry
from .refusals import RecordRefused, only
from .repair_plans import _text as text_of

MAX_DESTINATIONS = 100
NOT_COVERED = (
    "A file that a signed-in person downloads: whoever may read it takes it, and this service does not send it.",
    "What goes to the product's own engine, which a Stop also goes to.",
    "A stop, a pause and their records: they wait for no rule.",
)


def _read(given: object) -> list[dict]:
    if not isinstance(given, list) or len(given) > MAX_DESTINATIONS:
        raise RecordRefused("list_malformed", f"destinations is a list of at most {MAX_DESTINATIONS}")
    for one in given:
        # The core's own reading of a destination, asked about an event it can always read.
        found = data_policy.decide_outbound({"data_class": "public", "fields": ["uuid"]}, one or {})
        if "destination_unreadable" in found.reasons:
            raise RecordRefused("destination_malformed", (
                "each destination is an object of destination, classes and fields: its name, a list of "
                f"{', '.join(data_policy.DATA_CLASSES)}, and for each field take or remove"))
    if len({one["destination"] for one in given}) < len(given):
        raise RecordRefused("list_malformed", "each destination is named once")
    return given


def record(deployment, body: object, *, by) -> DestinationsEntry:
    """Record ``by``'s next version of where ``deployment``'s data may go."""
    body = only(body, frozenset({"destinations", "why", "supersedes"}), frozenset({"destinations", "why"}), "where data may go")
    return versions.append(
        DestinationsEntry, deployment, {}, {"destinations": _read(body["destinations"])}, what="where data may go",
        why=text_of(body["why"], "why"), supersedes=body.get("supersedes"), digest=where_data_goes.digest, by=by, now=timezone.now())


def _connected(deployment) -> list[dict]:
    """The systems this deployment sends to today, by the name a rule has to use."""
    from assurance.models import ConnectorBinding

    names = set()
    for binding in ConnectorBinding.objects.filter(deployment=deployment):
        address = binding.build_connector().address() if binding.is_operational() else None
        if address:
            names.add((where_data_goes.named(binding.connector, address), where_data_goes.FINDING))
    return [
        {"destination": name, "takes": kind,
         "answer": where_data_goes.ask([deployment.pk], name, kind).as_dict()} for name, kind in sorted(names)]


def serve(deployment) -> dict:
    row = next(iter(where_data_goes.in_force([deployment.pk])), None)
    readable = row is not None and versions.intact(row, where_data_goes.digest)
    said = where_data_goes.NOT_WRITTEN if row is None else (
        "what a destination may take is written down; any other destination is held" if readable else
        f"{where_data_goes.NOT_READ}: it is not as it was recorded")
    return {
        "written": row is not None, "said": said,
        "version": None if row is None else row.version, "digest": None if row is None else row.content_digest,
        "why": None if row is None else row.why, "by": None if row is None else row.by_name,
        "at": None if row is None else row.at.isoformat(), "destinations": row.destinations if readable else [],
        "connected": _connected(deployment),
        "sent_out": [
            {"kind": name, "is": kind.said, "data_class": kind.data_class, "fields": list(kind.fields),
             "not_without": list(kind.needed)} for name, kind in where_data_goes.KINDS.items()],
        "classes": dict(data_policy.DATA_CLASSES), "not_covered": list(NOT_COVERED),
    }
