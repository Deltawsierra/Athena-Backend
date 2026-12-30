"""Check the signed answer on a release, offline: may this product ship at this commit?

    python tools/check_release_decision.py answer.json --engine athena-engine \\
        --build <40-hex commit> --keys release:<hex public key> \\
        --max-age 6h --store-id <store id>

``answer.json`` is the short answer that whoever runs the tester gives a product: which product and
commit it is for, ``release``, ``hold`` or ``not known``, each gate by name with one word, when it
was made, until when it holds, a reference, and a signature. The product may ship only where the
answer is whole, is signed by a key of ``--keys`` for the store ``--store-id``, is about this
product at this commit, still holds and is no older than ``--max-age``, says ``release``, and says
of every gate this product needs that it passed. Anything else is refused, with every reason.

IT READS THE SHORT ANSWER ONLY. The tester's full decision is refused, unread: it is for the
tester's side. So nothing here can say why a gate did not pass: ask whoever runs the tester, and
name the reference. Nothing else of the file is ever printed.

EXIT STATUS. 0: it may ship. 1: it may not, or the file cannot be read. 2: an argument is missing
or cannot be read, ``--keys`` included.

ONE FILE, THE SAME IN EVERY REPOSITORY. It needs Python 3.11 and ``cryptography`` and nothing else.
It reads the one file it is given and its arguments, writes nothing and asks no network. Its rules
are kept beside what makes the answer, and a test there runs it over what is made. Change it there
first, then copy it, and its digest in the workflow and the test of each repository with it.

IT DOES NOT ask whether a newer answer exists: fetch the latest one. An answer that was good and is
overtaken stays good here until its time is over. It is on no stop path.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

SCHEMA = "minotaur.release-answer/1"
ALGORITHM = "ed25519"
FUTURE_SKEW = timedelta(minutes=5)
#: An answer is under 4 KiB. More than this is something else.
MAX_BYTES = 64 * 1024

RELEASE, HOLD, NOT_KNOWN = "release", "hold", "not known"
PASSED, NOT_PASSED = "passed", "not passed"

#: The gates every product is held to, and the ones that some are held to beside them.
GATES = (
    *("Detection", "Precision", "Policy", "Action Gate", "SPINE", "Evidence", "Performance"),
    *("Coverage", "Regression"),
)
MORE_GATES: Mapping[str, tuple[str, ...]] = {
    "athena-engine": (
        *("found", "left alone", "held back", "stops", "screened", "curriculum", "a long log"),
        *("an outside look", "warnings", "in the field"),
    ),
}
FIELDS = frozenset(
    "schema product build decision gates made_at holds_until reference signature".split()
)
FULL = (
    "this is the tester's full decision, which is for the tester's side alone. This check reads "
    "the short answer and nothing else: fetch /releases/latest/answer, and delete this file"
)
ASK = "ask whoever runs the tester"

_MOMENT = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
_REFERENCE = re.compile(r"[0-9a-f]{32}")


class Refused(ValueError):
    """An argument or the file cannot be read. What it says holds nothing of the file."""


def load_keys(text: str) -> dict[str, Any]:
    """``name:hex[,name:hex...]`` as ``{name: Ed25519PublicKey}``."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise Refused("no signature can be read here: pip install cryptography") from exc
    keys: dict[str, Any] = {}
    for place, entry in enumerate((part.strip() for part in text.split(",")), 1):
        if not entry:
            continue
        name, _, hex_key = (part.strip() for part in entry.partition(":"))
        if not name or not hex_key:
            raise Refused(f"entry {place} is not 'name:hex-public-key'")
        if name in keys:
            raise Refused(f"entry {place} has the name of one before it: a name is one key's")
        try:
            keys[name] = Ed25519PublicKey.from_public_bytes(bytes.fromhex(hex_key))
        except ValueError as exc:
            raise Refused(f"entry {place} is not a 32-byte hex ed25519 public key") from exc
    if not keys:
        raise Refused("it names no key, so no signature can be read")
    return keys


def signed_bytes(answer: Mapping[str, Any], *, key_id: str, store_id: str) -> bytes:
    """What the signature is over: the answer without it, the key's name, and the store's id,
    which the answer does not show."""
    whole = {name: value for name, value in answer.items() if name != "signature"}
    whole |= {"algorithm": ALGORITHM, "key_id": key_id, "store": store_id}
    text = json.dumps(whole, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return text.encode("ascii")


def _signature_problem(
    answer: Mapping[str, Any], keys: Mapping[str, Any], store_id: str
) -> str | None:
    """Why the signature vouches for nothing, or ``None`` where it does."""
    from cryptography.exceptions import InvalidSignature

    held = answer["signature"]
    if held is None:
        return "nobody signed it"
    if not isinstance(held, Mapping) or set(held) != {"algorithm", "key_id", "value"}:
        return "its signature cannot be read"
    key_id, value = held["key_id"], held["value"]
    if held["algorithm"] != ALGORITHM or not isinstance(key_id, str) or not isinstance(value, str):
        return "its signature cannot be read"
    if key_id not in keys:
        return "it is signed with a key that --keys does not hold"
    try:
        signed = signed_bytes(answer, key_id=key_id, store_id=store_id)
        keys[key_id].verify(bytes.fromhex(value), signed)
    except (InvalidSignature, ValueError, RecursionError):
        return (
            "its signature does not fit: it was changed, or signed with another key of that name, "
            "or for another store than --store-id"
        )
    return None


def _moment(stamp: Any) -> datetime | None:
    if not isinstance(stamp, str) or not _MOMENT.fullmatch(stamp):
        return None
    try:
        return datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        return None


def _time_problems(answer: Mapping[str, Any], max_age: timedelta, now: datetime) -> list[str]:
    made, until = _moment(answer["made_at"]), _moment(answer["holds_until"])
    if made is None or until is None or until <= made:
        return ["when it was made and until when it holds cannot be read"]
    problems = []
    if made - now > FUTURE_SKEW:
        problems.append(f"it was made at {answer['made_at']}, in the future of this clock")
    if now > until:
        problems.append(f"it held until {answer['holds_until']}: a new decision is needed")
    if now - made > max_age:
        problems.append(
            f"it was made at {answer['made_at']}, longer ago than --max-age ({max_age})"
        )
    return problems


def words_of(answer: Mapping[str, Any], product: str) -> dict[str, str] | None:
    """Each gate that ``product`` needs with its one word, or ``None`` where the answer does not
    name exactly these, each once and each with one of the three words."""
    names = (*GATES, *MORE_GATES.get(product, ()))
    held = answer["gates"]
    if not isinstance(held, list) or len(held) != len(names):
        return None
    words: dict[str, str] = {}
    for one in held:
        if not isinstance(one, Mapping) or set(one) != {"gate", "word"}:
            return None
        gate, word = one["gate"], one["word"]
        if gate not in names or word not in (PASSED, NOT_PASSED, NOT_KNOWN) or gate in words:
            return None
        words[gate] = word
    return {name: words[name] for name in names}


def check(
    answer: Any,
    *,
    product: str,
    build: str,
    keys: Mapping[str, Any],
    max_age: timedelta,
    store_id: str,
    now: datetime | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Every reason why ``answer`` does not let ``product`` at ``build`` ship, none only where it
    does, and the word for each gate where the signature vouches for them."""
    if not isinstance(answer, Mapping):
        return ["it is not a JSON object"], {}
    if "kind" in answer or "decision" in answer and isinstance(answer["decision"], Mapping):
        return [FULL], {}
    if answer.get("schema") != SCHEMA:
        return [f"it is no answer of the form {SCHEMA}"], {}
    if set(answer) != FIELDS:
        return ["it does not hold the fields of such an answer, each and no other"], {}
    problem = _signature_problem(answer, keys, store_id)
    problems = [problem] if problem else []
    ours = not problem and (answer["product"], answer["build"]) == (product, build)
    if answer["product"] != product:
        problems.append(f"it is not about {product}")
    if answer["build"] != build:
        problems.append(f"it is not about the commit {build}")
    if not isinstance(answer["reference"], str) or not _REFERENCE.fullmatch(answer["reference"]):
        problems.append("its reference cannot be read")
    problems += _time_problems(answer, max_age, (now or datetime.now(UTC)).astimezone(UTC))
    words = words_of(answer, product)
    if words is None:
        problems.append(f"it does not name the gates of {product}, each once with one word")
    decision = answer["decision"]
    if decision not in (RELEASE, HOLD, NOT_KNOWN):
        problems.append(f"its decision is neither {RELEASE} nor {HOLD} nor {NOT_KNOWN}")
    elif decision != RELEASE:
        problems.append(f"the decision is: {decision}")
    elif words is not None and set(words.values()) != {PASSED}:
        problems.append(f"it says {RELEASE}, and its gates do not come to that")
    return problems, words if ours and words is not None else {}


# ------------------------------------------------------------------------------- the command

_DURATION = re.compile(r"([1-9][0-9]{0,8})([smhd]?)")
_UNIT_SECONDS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def duration(text: str) -> timedelta:
    """``90s``, ``30m``, ``6h``, ``2d`` or plain seconds."""
    match = _DURATION.fullmatch(text.strip())
    if match is None:
        raise argparse.ArgumentTypeError(
            f"{text!r} is not a duration: a positive whole number of s, m, h or d (e.g. 6h)"
        )
    return timedelta(seconds=int(match.group(1)) * _UNIT_SECONDS[match.group(2)])


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({name for name, _ in pairs}) != len(pairs):
        raise Refused("a name stands in it twice")
    return dict(pairs)


def _no_number(_name: str) -> Any:
    raise Refused("it holds a number that is none")


def read(path: str) -> Any:
    """The file as JSON, or :class:`Refused` without a word of what it holds."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
    except OSError as exc:
        raise Refused(f"it cannot be opened ({type(exc).__name__})") from exc
    if len(raw) > MAX_BYTES:
        raise Refused(f"it is over {MAX_BYTES} bytes, and an answer is far under that")
    try:
        text = raw.decode("utf-8")
        return json.loads(text, object_pairs_hook=_once, parse_constant=_no_number)
    except Refused:
        raise
    except (ValueError, RecursionError) as exc:
        raise Refused("it is not JSON") from exc


def main(
    argv: Sequence[str] | None = None,
    *,
    out: Callable[[str], None] = print,
    now: datetime | None = None,
) -> int:
    """The command. ``now`` is the clock the answer's times are read by, the real one by default."""
    asked = argparse.ArgumentParser(
        prog="check_release_decision.py",
        description="Check the signed answer on a release offline: no store, no network.",
    )
    asked.add_argument("file", metavar="answer", help="the short answer, as the store gave it")
    asked.add_argument("--engine", required=True, help="the product being released")
    asked.add_argument("--build", required=True, help="the full 40-hex commit being released")
    asked.add_argument(
        "--keys", required=True, help="trusted RELEASE public keys: name:hex[,name:hex...]"
    )
    asked.add_argument(
        "--max-age",
        required=True,
        type=duration,
        help="refuse an answer made longer ago than this, also where it still holds: 30m, 6h",
    )
    asked.add_argument("--store-id", required=True, help="the id of the store it must come from")
    args = asked.parse_args(argv)
    try:
        keys = load_keys(args.keys)
    except Refused as exc:
        out(f"release gate: cannot read --keys: {exc}")
        return 2
    try:
        answer = read(args.file)
    except Refused as exc:
        out(f"release gate: cannot read the answer: {exc}")
        return 1
    problems, words = check(
        answer,
        product=args.engine,
        build=args.build,
        keys=keys,
        max_age=args.max_age,
        store_id=args.store_id,
        now=now,
    )
    said = "may NOT ship" if problems else f"may ship. The decision is: {RELEASE}"
    out(f"release gate: {args.engine}@{args.build} {said}")
    for problem in problems:
        out(f"  - {problem}")
    for gate, word in words.items():
        out(f"  {gate}: {word}" + (f" ({ASK})" if word == NOT_PASSED else ""))
    if unknown := [gate for gate, word in words.items() if word == NOT_KNOWN]:
        out(f"  what is not known: {', '.join(unknown)}")
    if words and problems and _REFERENCE.fullmatch(str(answer["reference"])):
        out(f"  the reference to ask with: {answer['reference']}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
