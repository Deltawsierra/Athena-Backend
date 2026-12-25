"""One downloaded copy of an OSV file, read as a stream to plain advisory documents.

OSV publishes one zip for each ecosystem, one JSON record for each advisory. A copy is read
one record at a time, and only the records that name something a deployment owns are kept, so
no request for an advisory ever says what a customer runs: the whole file comes in, and the
choosing happens here (:func:`read_copy`).

**Every bound is asked before what it bounds is read** (:class:`Limits`): the file's length
before a byte of it, the archive's directory before it is held, a record's unpacked length
as it is unpacked, all of them together, how many there are, and how long it all takes. A
bound that is met refuses the whole copy (:class:`CopyRefused`), and the caller keeps the one
it had. So does a record packed in a way that has no bound of its own, or one that is
encrypted. An entry's name is read by nobody: not as a path, not as an id, and not in a
refusal. Nothing is ever written.

**What is kept** (:class:`OsvCopy`). ``documents`` are plain objects with the fields of
Mythos-Core's ``mythos.advisory/v1``. A range OSV writes as a row of events is written as
one range from each ``introduced`` to the ``fixed`` or ``last_affected`` after it. Events in
any other order, and a kind of range nobody here can read, are kept as a range that reads
"cannot be read" (:data:`UNREADABLE_RANGE`), never dropped: a range that is left out would
read as "not affected". A range of commits beside a range or a list of versions for the same
package says the same thing again, and is left to it.

A record that cannot be read is not passed over in silence, unless it plainly names nothing
that is owned. It is given with its place in the file and, where they could be told, its id
and the owned products it names (:class:`Unread`): whoever reads the copy must not say that
nothing is published for them.

``newest_change`` is the latest ``modified`` of any record, kept or not, and says how old the
news in the file is. The text of a record is its publisher's: kept as text, and nothing in
it is followed. An address kept with a document is made from its id, never taken from it.

No Django, no database, no network. The clock is the caller's, for the time bound alone.
"""

from __future__ import annotations

import hashlib
import re
import struct
import time
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, BinaryIO, NoReturn

from mythos_core import strict

from .product_ids import folded, instant, product_id, version

ADVISORY_SCHEMA = "mythos.advisory/v1"
SOURCE = "osv"
#: The ecosystems read, by OSV's own name, and the kind of product id each has.
ECOSYSTEMS: Mapping[str, str] = MappingProxyType(
    {"PyPI": "pypi", "npm": "npm", "Go": "golang", "crates.io": "cargo"}
)
FLAW = "flaw"
MALICIOUS_RELEASE = "malicious_release"
#: The weakness OSV's sources file embedded malicious code under.
_EMBEDDED_MALICIOUS_CODE = "CWE-506"
#: A range no version can be held to. It reads "cannot be read", which is what it is.
UNREADABLE_RANGE: Mapping[str, Any] = MappingProxyType(
    {"kind": "commit", "introduced": None, "last_affected": None, "fixed": None}
)

#: Why a copy is refused, each in the words it is said in.
REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "too_large": "the file is longer than the longest copy read",
        "not_an_archive": "the file is not a zip archive that can be read to its end",
        "directory_too_large": "the archive's list of its entries is longer than is read",
        "too_many_records": "the archive holds more records than are read",
        "record_too_large": "a record unpacks to more than the longest one read",
        "unpacked_too_large": "the records unpack to more than is read in one copy",
        "packed_another_way": "a record is encrypted, or packed in a way that is not read here",
        "too_slow": "reading the copy took longer than it may",
        "no_records": "the archive holds no record",
        "too_many_unread": "more records could not be read than a copy may hold",
        "too_many_kept": "more records name owned products than are kept",
    }
)

MAX_ALIASES = 1_000
MAX_SEVERITIES = 50
MAX_AFFECTED = 5_000
MAX_RANGES = 1_000
MAX_VERSIONS = 20_000
MAX_TEXT = 300
_ID = re.compile(r"[A-Za-z0-9._:-]+")
_CHUNK = 1024 * 1024
#: The ways of packing whose reader never unpacks more than it is asked for.
_BOUNDED_WAYS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)


@dataclass(frozen=True)
class Limits:
    """What one copy may cost. Set by hand until measured on the real files; the npm file,
    the largest read, was said to be near 218 MB with some 230,000 records in October 2026."""

    file_bytes: int = 512 * 1024 * 1024
    directory_bytes: int = 32 * 1024 * 1024
    records: int = 500_000
    record_bytes: int = 8 * 1024 * 1024
    unpacked_bytes: int = 8 * 1024 * 1024 * 1024
    seconds: float = 900.0
    unread: int = 1_000
    kept: int = 20_000


LIMITS = Limits()


class CopyRefused(Exception):
    """A copy that is not read. ``code`` is one of :data:`REFUSALS`, and the message says it
    in words and nothing of what the file holds."""

    def __init__(self, code: str) -> None:
        super().__init__(REFUSALS[code])
        self.code = code


def _refuse(code: str) -> NoReturn:
    raise CopyRefused(code)


@dataclass(frozen=True)
class Unread:
    """A record that could not be read: its place in the archive, counted from one, its id
    where that could be told, and the owned products it names. ``products`` is None where not
    even that is known, so that it may name any of them."""

    place: int
    advisory_id: str | None
    products: tuple[str, ...] | None


@dataclass(frozen=True)
class OsvCopy:
    """What one copy held for the products asked about."""

    sha256: str
    size: int
    records: int
    newest_change: str | None
    documents: tuple[dict[str, Any], ...]
    unread: tuple[Unread, ...]


class _Unreadable(Exception):
    """A record that does not say what an advisory has to, with its id and the owned products
    it names as far as they could be told. Never leaves this module."""

    def __init__(self, advisory_id: str | None = None, products: tuple[str, ...] | None = None) -> None:
        super().__init__()
        self.advisory_id = advisory_id
        self.products = products


class _Bounded:
    """The file as the archive reader sees it: no single read is longer than the longest
    directory. The reader asks for the whole directory in one read, at the length the archive
    states, so this is where that length is held to a bound before any of it is."""

    def __init__(self, handle: BinaryIO, most: int) -> None:
        self._handle = handle
        self._most = most

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = self._most + 1
            data = self._handle.read(size)
            if len(data) == size:
                _refuse("directory_too_large")
            return data
        if size > self._most:
            _refuse("directory_too_large")
        return self._handle.read(size)

    def seek(self, *where: int) -> int:
        return self._handle.seek(*where)

    def tell(self) -> int:
        return self._handle.tell()

    def seekable(self) -> bool:
        return True


def read_copy(
    handle: BinaryIO,
    owned: Iterable[str],
    *,
    limits: Limits = LIMITS,
    clock: Callable[[], float] = time.monotonic,
) -> OsvCopy:
    """The advisories in ``handle``, an open OSV zip, that name one of ``owned`` or a product
    that looks like one, or :class:`CopyRefused`. ``owned`` are product ids. A copy is read to
    its end or refused: nothing of a refused one is given back."""
    wanted: dict[str, list[str]] = {}
    for product in owned:
        wanted.setdefault(folded(product), []).append(product)
    ends = clock() + limits.seconds
    size = handle.seek(0, 2)
    if size > limits.file_bytes:
        _refuse("too_large")
    handle.seek(0)
    whole = hashlib.sha256()
    while chunk := handle.read(_CHUNK):
        whole.update(chunk)
        if clock() > ends:
            _refuse("too_slow")

    documents: list[dict[str, Any]] = []
    unread: list[Unread] = []
    newest: str | None = None
    count = 0
    for raw in _records(handle, limits, clock, ends):
        count += 1
        try:
            changed, document, products = _record(raw, wanted)
        except _Unreadable as exc:
            if exc.products == ():
                continue
            unread.append(Unread(count, exc.advisory_id, exc.products))
            if len(unread) > limits.unread:
                _refuse("too_many_unread")
            continue
        newest = changed if newest is None else max(newest, changed)
        if document is not None and products:
            documents.append(document)
            if len(documents) > limits.kept:
                _refuse("too_many_kept")
    if not count:
        _refuse("no_records")
    return OsvCopy(whole.hexdigest(), size, count, newest, tuple(documents), tuple(unread))


def _records(handle: BinaryIO, limits: Limits, clock: Callable[[], float], ends: float) -> Iterator[bytes]:
    """The bytes of each record, one at a time, each and all of them within their bounds."""
    unpacked = 0
    try:
        with zipfile.ZipFile(_Bounded(handle, limits.directory_bytes)) as archive:
            entries = archive.infolist()
            if len(entries) > limits.records:
                _refuse("too_many_records")
            for entry in entries:
                if clock() > ends:
                    _refuse("too_slow")
                if entry.flag_bits & 0x1 or entry.compress_type not in _BOUNDED_WAYS:
                    _refuse("packed_another_way")
                with archive.open(entry) as member:
                    raw = member.read(limits.record_bytes + 1)
                if len(raw) > limits.record_bytes:
                    _refuse("record_too_large")
                unpacked += len(raw)
                if unpacked > limits.unpacked_bytes:
                    _refuse("unpacked_too_large")
                yield raw
    except (zipfile.BadZipFile, zlib.error, struct.error, EOFError, OSError, ValueError, NotImplementedError):
        _refuse("not_an_archive")


# ------------------------------------------------------------------------- one record


def _record(raw: bytes, wanted: Mapping[str, list[str]]) -> tuple[str, dict[str, Any] | None, tuple[str, ...]]:
    """When a record was changed, its document where it names a product asked about, and those
    products. :class:`_Unreadable` carries the id and the products, as far as they are known."""
    try:
        record = strict.loads(raw, floats=True)
    except strict.StrictRefused:
        raise _Unreadable from None
    if type(record) is not dict:
        raise _Unreadable
    given = record.get("id")
    own = given if _is_id(given) else None
    named = _products(record.get("affected"), wanted)
    changed = instant(record.get("modified"))
    if own is None or named is None or changed is None:
        raise _Unreadable(own, named)
    if not named:
        return changed, None, ()
    try:
        return changed, _document(record, own, changed), named
    except _Unreadable:
        raise _Unreadable(own, named) from None


def _products(affected: object, wanted: Mapping[str, list[str]]) -> tuple[str, ...] | None:
    """The products asked about that a record names, or None where that cannot be told."""
    if affected is None:
        return ()
    if type(affected) is not list:
        return None
    found: dict[str, None] = {}
    for entry in affected:
        if type(entry) is not dict:
            return None
        package = entry.get("package")
        if package is None:
            continue
        if type(package) is not dict or type(package.get("ecosystem")) is not str:
            return None
        kind = ECOSYSTEMS.get(package["ecosystem"])
        if kind is None:
            continue
        product = product_id(kind, package.get("name"))
        if product is None:
            return None
        found.update(dict.fromkeys(wanted.get(folded(product), ())))
    return tuple(found)


def _document(record: dict[str, Any], own: str, changed: str) -> dict[str, Any]:
    aliases = [one for one in dict.fromkeys(_items(record.get("aliases"), MAX_ALIASES)) if one != own]
    if not all(_is_id(one) for one in aliases):
        raise _Unreadable
    specific = record.get("database_specific")
    specific = specific if type(specific) is dict else {}
    publisher = own.partition("-")[0]
    return {
        "schema": ADVISORY_SCHEMA,
        "id": own,
        "aliases": aliases,
        "source": SOURCE,
        "publisher": publisher,
        "published_at": _instant_or_none(record.get("published")),
        "modified_at": changed,
        "withdrawn_at": _instant_or_none(record.get("withdrawn")),
        "kind": _kind((own, *aliases), specific),
        "severities": _severities(record, specific, publisher),
        "affected": _affected(record["affected"]),
        "url": f"https://osv.dev/vulnerability/{own}",
    }


def _is_id(value: object) -> bool:
    return type(value) is str and 0 < len(value) <= 128 and _ID.fullmatch(value) is not None


def _items(value: object, most: int) -> list[Any]:
    if value is None:
        return []
    if type(value) is not list or len(value) > most:
        raise _Unreadable
    if not all(type(one) in (str, dict) for one in value):
        raise _Unreadable
    return value


def _instant_or_none(value: object) -> str | None:
    """An instant, or None where none is given. One that is given and cannot be read is not
    none: a withdrawal nobody can date is still a withdrawal."""
    if value is None:
        return None
    read = instant(value)
    if read is None:
        raise _Unreadable
    return read


def _kind(ids: Iterable[str], specific: dict[str, Any]) -> str:
    weaknesses = specific.get("cwe_ids")
    if any(one.startswith("MAL-") for one in ids):
        return MALICIOUS_RELEASE
    if type(weaknesses) is list and _EMBEDDED_MALICIOUS_CODE in weaknesses:
        return MALICIOUS_RELEASE
    return FLAW


def _severities(record: dict[str, Any], specific: dict[str, Any], publisher: str) -> list[dict[str, str]]:
    """How bad the publisher says it is, in its own words. Nothing is worked out, and a text
    that is no line is left out: no answer rests on one."""
    said = [one.get("score") for one in _items(record.get("severity"), MAX_SEVERITIES) if type(one) is dict]
    kept = [
        text
        for text in (specific.get("severity"), *said)
        if type(text) is str and text.strip() and text.isprintable() and len(text) <= MAX_TEXT
    ]
    return [{"said_by": publisher, "value": text} for text in kept[:MAX_SEVERITIES]]


def _affected(entries: list[Any]) -> list[dict[str, Any]]:
    """What a record says of each product of a kind read here."""
    if len(entries) > MAX_AFFECTED:
        raise _Unreadable
    held = []
    for entry in entries:
        package = entry.get("package")
        kind = None if package is None else ECOSYSTEMS.get(package["ecosystem"])
        if kind is None:
            continue
        versions = [version(one) for one in _items(entry.get("versions"), MAX_VERSIONS)]
        if None in versions:
            raise _Unreadable
        ranges = _ranges(_items(entry.get("ranges"), MAX_RANGES), bool(versions))
        held.append({"product_id": product_id(kind, package["name"]), "ranges": ranges, "versions": versions})
    return held


def _ranges(given: list[Any], listed: bool) -> list[dict[str, Any]]:
    held: list[dict[str, Any]] = []
    commits = False
    for one in given:
        if type(one) is not dict:
            raise _Unreadable
        if one.get("type") == "GIT":
            commits = True
        elif one.get("type") in ("SEMVER", "ECOSYSTEM"):
            held.extend(_between(one.get("events")))
        else:
            held.append(dict(UNREADABLE_RANGE))
        if len(held) > MAX_RANGES:
            raise _Unreadable
    if commits and not held and not listed:
        held.append(dict(UNREADABLE_RANGE))
    return held


def _between(events: object) -> list[dict[str, Any]]:
    """One range from each ``introduced`` to the end after it. A row of events in any other
    order, or with one this does not know, is one range that cannot be read."""
    unreadable = [dict(UNREADABLE_RANGE)]
    if type(events) is not list or not events or len(events) > 2 * MAX_RANGES:
        return unreadable
    held: list[dict[str, Any]] = []
    is_open = False
    for event in events:
        if type(event) is not dict or len(event) != 1:
            return unreadable
        [(name, text)] = event.items()
        read = version(text)
        if read is None or name not in ("introduced", "fixed", "last_affected"):
            return unreadable
        if (name == "introduced") is is_open:
            return unreadable
        if name == "introduced":
            held.append({"kind": "version", "introduced": read, "last_affected": None, "fixed": None})
        else:
            held[-1][name] = read
        is_open = name == "introduced"
    return held
