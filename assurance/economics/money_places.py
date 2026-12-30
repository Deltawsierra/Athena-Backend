"""The money finder: where money moves in a deployment, or a bill can grow, by what is recorded of
it (``docs/economics/spec-v1.md``, section 54.1).

It reads the deployment's own records and nothing else: its parts with the permissions declared
for them and the provider recorded for them, the parts a person declared, its open findings, the
hosts and the summary of its permission to test, and the names of its measured runs. It scans
nothing, sends nothing and guesses nothing: what a word may mean is in :mod:`.engine.money_places`,
where "seen" and "perhaps" are two words. A kind of place no record speaks of is asked.

It proposes. A person takes a proposal or drops it, with a reason
(:class:`.first_models.MoneyPlaceDecision`), and may take a place no record speaks of. A dropped one
stays away until its record says something else: the digest is taken over what was read, so a
part that was only seen again does not bring it back.

No figure comes from here, and no stop, claim or release reads it.
"""

from __future__ import annotations

from assurance.graph_refs import in_graph
from assurance.models import Asset, DeclaredComponent, Finding, Provider
from assurance.records import money_ways
from assurance.records.models import MeasuredRun

from .engine import money_places as words
from .engine import pack_registry
from .first_models import MoneyPlaceDecision
from .models import canonical_digest
from .typed_text import without_credentials

#: No more records of one table are read; what was left out is said.
READ_MAX = 500
NAME_MAX = 160
TAKEN, DROPPED, WAITS = "taken", "dropped", "waits"
_AI_KINDS = {Asset.Kind.MODEL, Asset.Kind.GATEWAY}
_AI_PROVIDERS = {
    Provider.Kind.MODEL_PROVIDER,
    Provider.Kind.GATEWAY,
    Provider.Kind.EMBEDDING,
}
_CLOUD_PROVIDERS = {
    Provider.Kind.CLOUD,
    Provider.Kind.VECTOR_DB,
    Provider.Kind.OBSERVABILITY,
}
_OVER = (
    Finding.Status.CLOSED,
    Finding.Status.FALSE_POSITIVE,
    Finding.Status.INVALIDATED,
)


def _shown(value) -> str:
    return without_credentials(str(value))[:NAME_MAX]


def _place(
    kind: str,
    word: str,
    table: str,
    ref: str,
    name: str,
    because: str,
    read,
    asset=None,
) -> dict:
    place = words.KINDS[kind]
    return {
        "place": canonical_digest({"kind": kind, "table": table, "ref": ref}),
        "kind": kind,
        "says": place.says,
        "word": word,
        "word_means": words.WORDS_SAY[word],
        "because": because,
        "record": None
        if not table
        else {"table": table, "uuid": ref, "name": _shown(name)},
        "record_digest": canonical_digest({"word": word, "read": read}),
        "part": asset,
        "fits": _fits(place),
    }


def _fits(place: words.Place) -> list[dict]:
    out = []
    for (pack, template), why in place.fits:
        found = next(
            t for t in pack_registry.PACKS[pack].templates if t.template_id == template
        )
        out.append({"pack": pack, "template": template, "name": found.name, "why": why})
    return out


def _by_name(value, what: str) -> dict[str, tuple[str, str]]:
    return {
        kind: (words.PERHAPS, f'{what} holds the word "{word}"')
        for kind, word in words.in_name(value).items()
    }


def _of_asset(asset: Asset) -> dict[str, tuple[str, str]]:
    label = asset.get_kind_display()
    found = _by_name(asset.name, f"The name of this part ({label})") or _by_name(
        asset.identifier, f"The address of this part ({label})"
    )
    metadata = asset.metadata if isinstance(asset.metadata, dict) else {}
    declared = metadata.get("permissions")
    for kind, (word, permission) in words.in_permissions(
        declared if isinstance(declared, list) else []
    ).items():
        found[kind] = (
            word,
            f'The permission "{_shown(permission)}" is declared for this part',
        )
    provider = asset.provider
    if provider is not None and provider.kind in _AI_PROVIDERS:
        found["metered_ai"] = (
            words.SEEN,
            (
                f"An outside AI provider is recorded for it: {_shown(provider.name)}. "
                "Whether it charges by use is not recorded"
            ),
        )
    elif provider is not None and provider.kind in _CLOUD_PROVIDERS:
        found["metered_cloud"] = (
            words.SEEN,
            (
                f"An outside cloud service is recorded for it: {_shown(provider.name)}. "
                "Whether it charges by use is not recorded"
            ),
        )
    elif asset.kind in _AI_KINDS:
        found["metered_ai"] = (
            words.PERHAPS,
            "It is an AI model or a gateway to one, and no outside provider is recorded",
        )
    return found


def _of_declared(part: DeclaredComponent) -> dict[str, tuple[str, str]]:
    found = _by_name(part.name, "The name of this declared part")
    if part.provider_name and part.kind in _AI_KINDS:
        found["metered_ai"] = (
            words.SEEN,
            (
                f"A person declared an AI from an outside provider: {_shown(part.provider_name)}. "
                "Whether it charges by use is not recorded"
            ),
        )
    elif part.provider_name:
        found["metered_cloud"] = (
            words.PERHAPS,
            f"A person declared an outside provider: {_shown(part.provider_name)}",
        )
    return found


def _records(deployment, notes: list[str]):
    """``(table, uuid, name, found, what was read, part)`` for each record that speaks of money."""

    def some(rows, what: str) -> list:
        rows = list(rows[: READ_MAX + 1])
        if len(rows) > READ_MAX:
            notes.append(f"Only the first {READ_MAX} {what} were read.")
        return rows[:READ_MAX]

    parts = (
        Asset.objects.filter(deployment=deployment)
        .select_related("provider")
        .order_by("id")
    )
    for asset in in_graph(some(parts, "parts")):
        yield "part", str(asset.uuid), asset.name, _of_asset(asset), str(asset.uuid)
    for part in some(
        DeclaredComponent.objects.filter(deployment=deployment).order_by("id"),
        "declared parts",
    ):
        yield "declared part", str(part.uuid), part.name, _of_declared(part), None
    findings = (
        Finding.objects.filter(deployment=deployment)
        .exclude(status__in=_OVER)
        .select_related("asset")
    )
    for finding in some(findings.order_by("id"), "findings"):
        found = _by_name(finding.title, "The title of this finding") or _by_name(
            finding.finding_type, "The type of this finding"
        )
        yield (
            "finding",
            str(finding.uuid),
            finding.title,
            found,
            str(finding.asset.uuid) if finding.asset_id else None,
        )
    seen = set()
    for run in some(
        MeasuredRun.objects.filter(deployment=deployment).order_by("id"),
        "measured runs",
    ):
        if run.family not in seen:
            seen.add(run.family)
            yield (
                "measured run",
                f"family {run.family}",
                run.family,
                _by_name(run.family, "The name of these tests"),
                None,
            )
    scope = deployment.engagement
    if scope is not None:
        hosts = scope.scope_hosts if isinstance(scope.scope_hosts, list) else []
        for host in hosts[:READ_MAX]:
            if isinstance(host, str):
                yield (
                    "permission to test",
                    f"host {host}",
                    host,
                    _by_name(host, "A host in the permission to test"),
                    None,
                )
        summary = _by_name(
            scope.scope_summary or "", "The summary of the permission to test"
        )
        yield "permission to test", "summary", "summary", summary, None


def find(deployment) -> dict:
    """Every place with what a person decided about it, and the kinds that are asked."""
    notes: list[str] = []
    places = []
    for table, ref, name, found, part in _records(deployment, notes):
        for kind, (word, because) in found.items():
            places.append(
                _place(
                    kind, word, table, ref, name, f"{because}.", [name, because], part
                )
            )
    spoken = {p["kind"] for p in places}
    asked = [
        _place(kind, words.ASKED, "", kind, "", place.asks, kind)
        for kind, place in words.KINDS.items()
        if kind not in spoken
    ]
    decided = {}
    broken = 0
    for row in MoneyPlaceDecision.objects.filter(deployment=deployment).order_by("id"):
        if row.holds():
            decided[row.place] = row
        else:
            broken += 1
    if broken:
        notes.append(f"{broken} recorded decisions no longer verify and were not read.")
    hidden = 0
    out = []
    named = money_ways.parts_named(deployment)
    for place in places + asked:
        # The ways on the list of ways money can be sent that name this part; none is said for a place with no part.
        place["ways"] = None if place["part"] is None else named.get(place["part"], [])
        row = decided.get(place["place"])
        same = row is not None and row.said["record_digest"] == place["record_digest"]
        place["standing"] = row.said["choice"] if same else WAITS
        place["chosen"] = (
            None
            if row is None
            else {
                **row.said,
                "uuid": str(row.uuid),
                "by": row.author_username,
                "recorded_at": row.recorded_at.isoformat(),
                "record_changed_since": not same,
            }
        )
        if place["standing"] == DROPPED:
            hidden += 1
        out.append(place)
    rank = {words.SEEN: 0, words.PERHAPS: 1, words.ASKED: 2}
    out.sort(key=lambda p: rank[p["word"]])
    return {
        "proposals": [
            p for p in out if p["word"] != words.ASKED and p["standing"] != DROPPED
        ],
        "asked": [
            p for p in out if p["word"] == words.ASKED and p["standing"] != DROPPED
        ],
        "dropped": [p for p in out if p["standing"] == DROPPED],
        "counts": {
            "seen": sum(p["word"] == words.SEEN for p in out),
            "perhaps": sum(p["word"] == words.PERHAPS for p in out),
            "asked": len(asked),
            "dropped": hidden,
        },
        "words": dict(words.WORDS_SAY),
        "notes": notes,
        "says": "Read from what is recorded of this system. Nothing was scanned and nothing was sent.",
    }


__all__ = ["DROPPED", "TAKEN", "WAITS", "find"]
