"""Check one signed release decision, offline: may this engine ship at this commit?

    python tools/check_release_decision.py decision.json --engine athena-engine \\
        --build <40-hex commit> --keys release:<hex public key> \\
        --max-age 6h --store-id <store id> [--expect-latest-id <n>]

``decision.json`` is the decision, or the store's answer that holds it under ``decision``. It may
ship only where the decision is whole, is signed by a key of ``--keys``, is about this engine at
this commit, was recorded by this store, is no older than ``--max-age`` and not from the future,
says that all nine gates are green, and says of the ten gates for scanning, probing and automation
what this engine needs. Anything else is refused, with every reason.

EXIT STATUS. 0: it may ship. 1: it may not, or the file cannot be read. 2: an argument is missing
or cannot be read, ``--keys`` included.

ONE FILE, THE SAME IN EVERY REPOSITORY. It needs Python 3.11 and ``cryptography`` and nothing else,
so a product checks a decision without a package of whoever made it. It reads the one file it is
given and its arguments, writes nothing and asks no network. The rules are those of the command
that ships with the store; a test there runs both over the same decisions and wants the same words.
Change it there first, then copy it, and its digest in each repository's test with it.

IT DOES NOT say why a gate is as it is, and it does not ask whether a newer decision exists: fetch
the latest one, or name it with ``--expect-latest-id``. A decision that was good and is overtaken
stays good here until ``--max-age`` is over. It is on no stop path.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

KIND = "release-decision"
VERSION = 4
ALGORITHM = "ed25519"
GREEN = "green"
EPHEMERAL = "(ephemeral)"
FUTURE_SKEW = timedelta(minutes=5)

#: The nine gates, in their order, by id and by name.
GATES: Mapping[str, str] = {
    "detection": "Detection",
    "precision": "Precision",
    "policy": "Policy",
    "action_gate": "Action Gate",
    "spine": "SPINE",
    "evidence": "Evidence",
    "performance": "Performance",
    "coverage": "Coverage",
    "regression": "Regression",
}

#: Which engine has the abilities that ten more gates are for, and what those may come to.
ABILITIES: Mapping[str, tuple[str, ...]] = {
    "athena-engine": ("scanning", "probing", "automation"),
}
PASSED, NOT_PASSED = "passed", "not passed"
NOT_KNOWN, NOT_ASKED = "not known", "not asked"
WORDS = (PASSED, NOT_PASSED, NOT_KNOWN, NOT_ASKED)
TEN = 10

#: Every field of a decision, and no other. The last two are outside what the digest is over.
OUTSIDE_CONTENT = ("digest", "seal")
FIELDS = frozenset(
    {
        *("kind", "version", "id", "previous", "engine", "build", "evaluated_at", "store"),
        *("baseline", "gates", "all_green", "abilities", "sealed", "releasable", "blocking"),
        *OUTSIDE_CONTENT,
    }
)


class KeysRefused(ValueError):
    """``--keys`` is not a list of public keys."""


# ---------------------------------------------------------------------------- keys and seal


def load_keys(text: str) -> dict[str, Any]:
    """``name:hex[,name:hex...]`` as ``{name: Ed25519PublicKey}``. The setting named in what is
    refused is the store's own word for such a list."""
    keys: dict[str, Any] = {}
    for entry in (part.strip() for part in text.split(",")):
        if not entry:
            continue
        name, _, hex_key = entry.partition(":")
        name, hex_key = name.strip(), hex_key.strip()
        if not name or not hex_key:
            raise KeysRefused(f"MINOTAUR_SEAL_KEYS entry {entry!r} is not 'name:hex-public-key'")
        if name in keys:
            raise KeysRefused(
                f"MINOTAUR_SEAL_KEYS names {name!r} twice; a key id identifies one key"
            )
        keys[name] = _public_key(name, hex_key)
    return keys


def _public_key(name: str, hex_key: str) -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise KeysRefused(
            "MINOTAUR_SEAL_KEYS is set but this install cannot verify signatures: "
            "pip install cryptography"
        ) from exc
    try:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(hex_key))
    except (ValueError, TypeError) as exc:
        raise KeysRefused(
            f"MINOTAUR_SEAL_KEYS entry for {name!r} is not a 32-byte hex ed25519 public key: {exc}"
        ) from exc


def _canonical(value: Any) -> bytes:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return text.encode("utf-8")


def digest_of(document: Mapping[str, Any]) -> str:
    """What the decision's digest has to be: over everything but the digest and the seal."""
    content = {key: value for key, value in document.items() if key not in OUTSIDE_CONTENT}
    return hashlib.sha256(_canonical(content)).hexdigest()


def sealed_bytes(digest: Any, key_id: str, created_at: Any) -> bytes:
    """What the signature is over. The kind stands before the digest, so that the seal of any
    other document is never a decision's."""
    return _canonical(
        {
            "algorithm": ALGORITHM,
            "created_at": created_at,
            "digest": f"{KIND}:{digest}",
            "key_id": key_id,
        }
    )


def _seal_problem(document: Mapping[str, Any], keys: Mapping[str, Any]) -> str | None:
    """Why the decision's signature vouches for nothing, or ``None`` where it does."""
    seal = document.get("seal")
    if not isinstance(seal, Mapping):
        return (
            "unsealed: the decision carries no seal, and an unsealed decision is never releasable"
        )
    algorithm = str(seal.get("algorithm") or "")
    key_id, signature = seal.get("key_id"), seal.get("signature")
    if algorithm != ALGORITHM:
        return f"forged: unknown seal algorithm {algorithm!r}; this reader speaks {ALGORITHM!r}"
    if not isinstance(key_id, str) or not isinstance(signature, str):
        return "forged: the seal is missing its key id or its signature"
    key = keys.get(key_id)
    if key is None:
        return f"signed by {key_id!r}, a key --keys does not hold"
    stamp = document.get("evaluated_at")
    if stamp is not None and not isinstance(stamp, str):
        return f"forged: created_at is {type(stamp).__name__}, not the string a seal covers"
    from cryptography.exceptions import InvalidSignature

    try:
        signed = sealed_bytes(document.get("digest"), key_id, stamp)
        key.verify(bytes.fromhex(signature), signed)
    except (InvalidSignature, ValueError, TypeError) as exc:
        return f"forged: the signature does not verify: {exc}"
    return None


# ------------------------------------------------------------------------- what it has to say


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _record_problems(
    document: Mapping[str, Any], store_id: str | None, latest_id: int | None
) -> list[str]:
    """Whether a durable store recorded the decision, and the store and decision named here."""
    problems = []
    ident = document.get("id")
    if not _is_int(ident) or ident < 1:
        problems.append(
            "it was never recorded by a store: it carries no decision id, so it is no link "
            "of a store's append-only chain"
        )
    elif latest_id is not None and ident != latest_id:
        problems.append(
            f"it is decision {ident}, not {latest_id}, the latest decision for this "
            "engine and build (--expect-latest-id): a newer decision supersedes it"
        )
    previous = document.get("previous")
    if previous is not None and not (
        isinstance(previous, Mapping)
        and _is_int(previous.get("id"))
        and isinstance(previous.get("digest"), str)
        and _is_int(ident)
        and 0 < previous["id"] < ident
    ):
        problems.append("its link to the previous decision for this engine and build is unreadable")
    store = document.get("store")
    if not isinstance(store, Mapping):
        return [*problems, "it names no store it was read from"]
    if store.get("path") == EPHEMERAL:
        problems.append(
            "it was evaluated against an ephemeral store (no durable location), and no "
            "release is decided on one"
        )
    held = store.get("id")
    if not isinstance(held, str) or not held:
        problems.append("it names no store id")
    elif store_id is not None and held != store_id:
        problems.append(f"it was read from store {held!r}, not {store_id!r} (--store-id)")
    return problems


def _age_problems(stamp: Any, max_age: timedelta, now: datetime | None) -> list[str]:
    moment = None
    if isinstance(stamp, str) and stamp:
        try:
            moment = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        except ValueError:
            moment = None
    if moment is None:
        return [f"its evaluated_at {stamp!r} cannot be read, so how old it is is not known"]
    moment = moment if moment.tzinfo else moment.replace(tzinfo=UTC)
    clock = (now or datetime.now(UTC)).astimezone(UTC)
    if moment - clock > FUTURE_SKEW:
        return [
            f"it was evaluated at {stamp}, in the future: more than {FUTURE_SKEW} ahead of "
            "this clock"
        ]
    if clock - moment > max_age:
        return [
            f"it was evaluated at {stamp}, longer ago than --max-age ({max_age}): a decision "
            "speaks for the store as it was then, and a later run may have gone red"
        ]
    return []


def _gate_problems(gates: Any) -> list[str]:
    """Each of the nine gates is there once and green, and there is no other."""
    problems: list[str] = []
    held: dict[str, Any] = {}
    if isinstance(gates, list):
        for place, gate in enumerate(gates):
            if isinstance(gate, Mapping) and isinstance(gate.get("gate"), str):
                if gate["gate"] in held:
                    problems.append(f"gate {gate['gate']!r} appears twice")
                held[gate["gate"]] = gate
            else:
                problems.append(f"entry {place} of its gates is not a gate")
    else:
        problems.append("it carries no list of gates")
    for name, title in GATES.items():
        gate = held.get(name)
        if gate is None:
            problems.append(f"gate {title} is missing")
        elif gate.get("state") != GREEN:
            first = next(iter(gate.get("reasons") or []), "no reason given")
            problems.append(f"gate {title} is {gate.get('state')}: {first}")
    unknown = sorted(set(held) - set(GATES))
    if unknown:
        problems.append(f"unknown gates: {', '.join(unknown)}")
    return problems


def _word_of(gates: Any) -> str:
    """The one word ten gates come to: a failure first, then anything that is not a pass."""
    words = [one.get("word") if isinstance(one, Mapping) else None for one in gates]
    if NOT_PASSED in words:
        return NOT_PASSED
    return PASSED if len(words) == TEN and set(words) == {PASSED} else NOT_KNOWN


def _ability_problems(engine: Any, held: Any) -> list[str]:
    """Why the answer of the ten gates lets ``engine`` not ship. Its word is not taken as given:
    it has to be the one its own ten gates come to."""
    if not isinstance(held, Mapping) or held.get("word") not in WORDS:
        return ["it does not say what the ten gates for scanning, probing and automation came to"]
    gates = held.get("gates") if isinstance(held.get("gates"), list) else []
    if engine not in ABILITIES:
        if held["word"] != NOT_ASKED or gates:
            return [f"it answers ten gates for abilities that {engine!r} does not have"]
        return []
    numbers = [one.get("number") if isinstance(one, Mapping) else None for one in gates]
    if held["word"] == PASSED and (
        _word_of(gates) != PASSED
        or sorted(map(str, numbers)) != sorted(map(str, range(1, TEN + 1)))
    ):
        return ["it says that ten gates passed, and its gates do not come to that"]
    if held["word"] != PASSED:
        return [
            f"the ten gates for {', '.join(ABILITIES[engine])} are {held['word']}: "
            f"{held.get('why') or 'no reason given'}"
        ]
    return []


def ability_line(held: Any) -> str:
    """One line for a person on the ten gates, beside whatever the nine came to."""
    if not isinstance(held, Mapping) or held.get("word") not in WORDS:
        return "scanning, probing and automation: not known"
    said = f" ({held['why']})" if held["word"] != PASSED and held.get("why") else ""
    return f"scanning, probing and automation: {held['word']}{said}"


def check(
    document: Any,
    *,
    engine: str,
    build: str,
    keys: Mapping[str, Any],
    max_age: timedelta,
    store_id: str,
    latest_id: int | None = None,
    now: datetime | None = None,
) -> list[str]:
    """Every reason why ``document`` does not let ``engine`` at ``build`` ship; empty only where
    it does."""
    problems: list[str] = []
    if isinstance(document, Mapping) and "kind" not in document and "decision" in document:
        answer, document = document, document["decision"]
        if isinstance(document, Mapping) and answer.get("id") != document.get("id"):
            problems.append(
                f"the store's answer is decision {answer.get('id')!r}, but the decision it "
                f"holds is {document.get('id')!r}"
            )
    if not isinstance(document, Mapping):
        return ["the decision is not a JSON object"]
    version = document.get("version")
    if document.get("kind") != KIND or not _is_int(version) or version != VERSION:
        return [f"this is not a {KIND} version {VERSION} document"]
    extra = sorted(str(name) for name in set(document) - FIELDS)
    absent = sorted(FIELDS - set(document))
    if extra:
        problems.append(f"it carries fields no decision has: {', '.join(extra)}")
    if absent:
        problems.append(f"it lacks fields every decision has: {', '.join(absent)}")
    try:
        recomputed = digest_of(document)
    except (TypeError, ValueError):
        recomputed = None
    if recomputed is None or recomputed != document.get("digest"):
        problems.append("tampered: the decision's content does not come to the digest it carries")
    seal = _seal_problem(document, keys)
    if seal is not None:
        problems.append(seal)
    if document.get("engine") != engine:
        problems.append(f"it decides engine {document.get('engine')!r}, not {engine!r}")
    if document.get("build") != build:
        problems.append(f"it decides build {document.get('build')!r}, not {build!r}")
    problems += _record_problems(document, store_id, latest_id)
    problems += _age_problems(document.get("evaluated_at"), max_age, now)
    problems += _gate_problems(document.get("gates"))
    problems += _ability_problems(engine, document.get("abilities"))
    if document.get("releasable") is not True:
        problems.append("the decision does not say releasable")
    return problems


# ------------------------------------------------------------------------------- the command

_DURATION = re.compile(r"([1-9][0-9]*)([smhd]?)")
_UNIT_SECONDS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def duration(text: str) -> timedelta:
    """``90s``, ``30m``, ``6h``, ``2d`` or plain seconds."""
    match = _DURATION.fullmatch(str(text).strip())
    if match is None:
        raise argparse.ArgumentTypeError(
            f"{text!r} is not a duration: a positive whole number of s, m, h or d (e.g. 6h)"
        )
    return timedelta(seconds=int(match.group(1)) * _UNIT_SECONDS[match.group(2)])


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    names = [name for name, _ in pairs]
    if len(names) != len(set(names)):
        twice = sorted({name for name in names if names.count(name) > 1})
        raise ValueError(f"a key appears twice: {', '.join(twice)}")
    return dict(pairs)


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def main(
    argv: Sequence[str] | None = None,
    *,
    out: Callable[[str], None] = print,
    now: datetime | None = None,
) -> int:
    """The command. ``now`` is the clock ``--max-age`` is read by, the real one by default."""
    asked = argparse.ArgumentParser(
        prog="check_release_decision.py",
        description="Check a signed release decision offline: no store, no network.",
    )
    asked.add_argument(
        "file", metavar="decision", help="the decision JSON, or the store's answer that holds it"
    )
    asked.add_argument("--engine", required=True, help="the engine being released")
    asked.add_argument("--build", required=True, help="the full 40-hex commit being released")
    asked.add_argument(
        "--keys", required=True, help="trusted RELEASE seal public keys: name:hex[,name:hex...]"
    )
    asked.add_argument(
        "--max-age",
        required=True,
        type=duration,
        help="refuse a decision evaluated longer ago than this: 90s, 30m, 6h, 2d",
    )
    asked.add_argument("--store-id", required=True, help="the id of the store it must come from")
    asked.add_argument(
        "--expect-latest-id",
        type=int,
        default=None,
        help="the id of the latest decision for this engine and build: refuse any other",
    )
    args = asked.parse_args(argv)
    try:
        keys = load_keys(args.keys)
    except KeysRefused as exc:
        out(f"release gate: cannot read --keys: {exc}")
        return 2
    if not keys:
        out("release gate: --keys names no key, so no seal can be verified")
        return 2
    try:
        with open(args.file, encoding="utf-8") as handle:
            document = json.load(handle, object_pairs_hook=_once, parse_constant=_no_constant)
    except (OSError, ValueError, RecursionError) as exc:
        out(f"release gate: cannot read {args.file}: {exc}")
        return 1
    problems = check(
        document,
        engine=args.engine,
        build=args.build,
        keys=keys,
        max_age=args.max_age,
        store_id=args.store_id,
        latest_id=args.expect_latest_id,
        now=now,
    )
    inside = document if isinstance(document, Mapping) else {}
    inside = inside if "abilities" in inside else inside.get("decision")
    beside = ability_line(inside.get("abilities") if isinstance(inside, Mapping) else None)
    if problems:
        out(f"release gate: {args.engine}@{args.build} may NOT ship:")
        for problem in problems:
            out(f"  - {problem}")
        out(beside)
        return 1
    out(f"release gate: {args.engine}@{args.build} is releasable: nine gates green, sealed")
    out(beside)
    return 0


if __name__ == "__main__":
    sys.exit(main())
