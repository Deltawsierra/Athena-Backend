"""A customer's own list of what a deployment is built from, read to plain components.

Six formats (:data:`FORMATS`), each as the tool that writes it prints it:

=============  ==================================================================
``pip``        ``pip list --format=json``
``npm``        ``npm ls --all --json``, which also prints its list when it exits with 1
``dpkg``       the ``dpkg-query`` command in :data:`DPKG_COMMAND`
``rpm``        the ``rpm`` command in :data:`RPM_COMMAND`
``cyclonedx``  a CycloneDX bill of materials, JSON
``spdx``       an SPDX 2 bill of materials, JSON
=============  ==================================================================

Each reader was held to a real list its tool printed, but ``rpm``: there was none to read.

:func:`read_list` gives a :class:`ListRead`: each component's product id
(:mod:`.product_ids`), its name and version, and how well each is known, in the words of
Mythos-Core's advisory rule:

- ``id_basis`` is ``exact`` when the list names the package in its own index, and ``guessed``
  when it does not: a bill of materials that gives no package address, or one that says the
  package came from elsewhere, and a package installed from a folder or from somewhere other
  than the public index. A guessed one is never read
  against an advisory. It is a question to the customer.
  npm writes a package it already listed without its address, so such a row is read by the
  row that has one; where no row of a list has one, a package is what its folder is called.
  An address in the public index names the package, whatever name it was installed under.
- ``version_basis`` is ``installed`` for what a package manager says is there, ``locked`` for
  a bill of materials, which speaks of the build and not of what runs today, and ``none``
  where no version is given.

A distribution publishes advisories for the package it builds from, and one of those makes
several that are installed. So a dpkg row is a component by its SOURCE package and that one's
version, and the installed ones stand beside it in ``packages``.

**What is not kept.** A path on the customer's machine, and an address, which can hold a
login: a version that is one is dropped and reads as not given, and where a package was
fetched from is looked at and forgotten. A row that cannot be read is counted with its place
and never quoted.

**Bounds, asked before the text is parsed**: :data:`MAX_BYTES` for the list,
:data:`MAX_COMPONENTS` for what it holds, :data:`MAX_NODES` for the branches of a tree, which
is walked with a stack and never by a function calling itself. A list past one is refused
whole (:class:`ListRefused`): a list cut short would read as one that is complete. What a
list takes follows its length.

A list proves nothing about what it leaves out, and whoever sends it says whether it is whole.

No Django, no database, no network, no clock, no file.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, BinaryIO, NoReturn
from urllib.parse import unquote

from mythos_core import strict

from .product_ids import instant, of_address, product_id, version

EXACT, GUESSED = "exact", "guessed"
INSTALLED, LOCKED, NONE = "installed", "locked", "none"

#: What a customer runs for a ``dpkg`` list: each installed package, and the source package it
#: was built from, whose version can be another one.
DPKG_COMMAND = (
    "dpkg-query -W -f='${Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\t${db:Status-Abbrev}\\n'"
)
#: What a customer runs for an ``rpm`` list.
RPM_COMMAND = "rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\n'"

#: The most bytes of a list, of components in it, and of branches walked in a tree.
MAX_BYTES = 5 * 1024 * 1024
MAX_COMPONENTS = 20_000
MAX_NODES = 200_000
#: The most places of unread rows that are named. All of them are counted.
MAX_PLACES = 20
MAX_NAME = 300

#: Why a list is refused, each in the words it is said in.
REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "format_unknown": "the format is not one of those read here",
        "distribution_needed": "a dpkg or rpm list needs the name of its distribution",
        "too_large": "the list is longer than the longest one read",
        "not_readable": "the list is not a text of the format it is said to be",
        "version_not_read": "the bill of materials is written in a version of its format that is not read here",
        "too_many": "the list holds more components than are read",
        "holds_nothing": "the list holds no component that can be read",
    }
)


class ListRefused(Exception):
    """A list that is not read. ``code`` is one of :data:`REFUSALS`, and the message says it
    in words and nothing of what the list holds."""

    def __init__(self, code: str) -> None:
        super().__init__(REFUSALS[code])
        self.code = code


def _refuse(code: str) -> NoReturn:
    raise ListRefused(code)


@dataclass(frozen=True)
class Component:
    """One component of a list. ``packages`` are the installed ones built from it, each with
    its own version, where the list tells them apart."""

    product_id: str
    id_basis: str
    name: str
    version: str | None
    version_basis: str
    packages: tuple[str, ...] = ()


@dataclass(frozen=True)
class ListRead:
    """What a list holds: its components, each once, in the list's order; when it says it was
    made, or None; how many rows could not be read, and the places of the first of them,
    counted from one; and how many rows were of something that is not installed, or is no
    component."""

    format: str
    made_at: str | None
    components: tuple[Component, ...]
    unread: int
    unread_places: tuple[int, ...]
    passed_over: int


class _Unread(Exception):
    """A row that cannot be read. Never leaves this module."""


#: A row that is no component: not installed, or a thing of another kind.
_PASSED = None
_Row = Component | None


def read_list(source: bytes | BinaryIO, form: str, *, distribution: str | None = None) -> ListRead:
    """The components in ``source``, bytes or an open file, written in ``form``, or
    :class:`ListRefused`. ``distribution`` (``debian``, ``redhat``) is needed for ``dpkg`` and
    ``rpm``, whose lists do not say whose packages they are."""
    reader = _READERS.get(form) if type(form) is str else None
    if reader is None:
        _refuse("format_unknown")
    if form in ("dpkg", "rpm") and ("/" in (distribution or "/") or product_id("deb", "x", distribution) is None):
        _refuse("distribution_needed")
    raw = source if isinstance(source, bytes) else source.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        _refuse("too_large")
    made_at, rows = reader(raw, distribution)
    held: dict[tuple[str, str | None], Component] = {}
    built: dict[tuple[str, str | None], dict[str, None]] = {}
    places: list[int] = []
    unread = passed = 0
    for place, row in enumerate(rows, 1):
        try:
            component = row()
        except _Unread:
            unread += 1
            if len(places) < MAX_PLACES:
                places.append(place)
            continue
        if component is _PASSED:
            passed += 1
            continue
        one = (component.product_id, component.version)
        kept = held.get(one)
        # One product at one version is one component, and is known as well as its best row.
        if kept is None or (kept.id_basis == GUESSED and component.id_basis == EXACT):
            held[one] = component
        if component.packages:
            built.setdefault(one, {}).update(dict.fromkeys(component.packages))
        if len(held) > MAX_COMPONENTS:
            _refuse("too_many")
    if not held:
        _refuse("holds_nothing")
    components = (replace(held[one], packages=tuple(built[one])) if one in built else held[one] for one in held)
    return ListRead(form, made_at, tuple(components), unread, tuple(places), passed)


#: What a reader gives: when the list was made, and each row as something to be asked.
_Rows = tuple[str | None, Iterable[Callable[[], _Row]]]


# ------------------------------------------------------------------------- small parts


def _json(raw: bytes) -> Any:
    try:
        return strict.loads(raw, floats=True)
    except strict.StrictRefused:
        _refuse("not_readable")


def _list_of(value: object) -> list[Any]:
    if type(value) is not list:
        _refuse("not_readable")
    return value


def _name(value: object) -> str:
    if type(value) is not str or not 0 < len(value) <= MAX_NAME or not value.strip() or not value.isprintable():
        raise _Unread
    return value


def _component(product: str | None, basis: str, name: str, stated: object, version_basis: str) -> Component:
    if product is None:
        raise _Unread
    read = version(stated)
    return Component(product, basis, name, read, version_basis if read is not None else NONE)


def _unaddressed(name: str, stated: object, version_basis: str) -> Component:
    """A component known by a name alone. A name that is a path is a place on somebody's
    machine, and is not kept: one with a slash in it makes no id."""
    if "\\" in name:
        raise _Unread
    return _component(product_id("other", name, "not-said"), GUESSED, name, stated, version_basis)


# ------------------------------------------------------------------- package managers


def _pip(raw: bytes, _: str | None) -> _Rows:
    def row(entry: Any) -> _Row:
        if type(entry) is not dict:
            raise _Unread
        name = _name(entry.get("name"))
        # Installed from a folder: a project that only shares a name with the index's.
        basis = GUESSED if entry.get("editable_project_location") else EXACT
        return _component(product_id("pypi", name), basis, name, entry.get("version"), INSTALLED)

    return None, _each(_list_of(_json(raw)), row)


#: Where npm says a package of its public index was fetched from: this, the package's own
#: name, ``/-/`` and a file.
_NPM_INDEX = "https://registry.npmjs.org/"


def _npm(raw: bytes, _: str | None) -> _Rows:
    root = _json(raw)
    if type(root) is not dict or type(root.get("dependencies", {})) is not dict:
        _refuse("not_readable")
    rows: list[tuple[str, Any]] = []
    # Every dependency in the tree. The project at its root is the customer's own.
    stack = [iter(root.get("dependencies", {}).items())]
    while stack:
        pair = next(stack[-1], None)
        if pair is None:
            stack.pop()
            continue
        rows.append(pair)
        if len(rows) > MAX_NODES:
            _refuse("too_many")
        below = pair[1].get("dependencies") if type(pair[1]) is dict else None
        if type(below) is dict and below:
            stack.append(iter(below.items()))
    told: dict[tuple[str, str], str] = {}
    for key, entry in rows:
        if type(entry) is dict and type(entry.get("resolved")) is str and type(entry.get("version")) is str:
            told.setdefault((key, entry["version"]), entry["resolved"])
    return None, _each(rows, lambda pair: _npm_row(*pair, told))


def _npm_row(key: str, entry: Any, told: Mapping[tuple[str, str], str]) -> _Row:
    if type(entry) is not dict:
        raise _Unread
    if entry.get("missing") is True or "version" not in entry:
        return _PASSED  # asked for by something, and not installed
    stated = entry["version"]
    fetched = entry.get("resolved", told.get((key, stated)) if type(stated) is str else None)
    if fetched is None:
        name = _name(key)
        return _component(product_id("npm", name), EXACT, name, stated, INSTALLED)
    package, mark, _ = str(fetched).removeprefix(_NPM_INDEX).partition("/-/")
    if not str(fetched).startswith(_NPM_INDEX) or not mark:
        name = _name(key)
        return _component(product_id("npm", name), GUESSED, name, stated, INSTALLED)
    name = _name(unquote(package))
    return _component(product_id("npm", name), EXACT, name, stated, INSTALLED)


def _lines(raw: bytes, fields: int) -> list[list[str]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        _refuse("not_readable")
    rows = [line.removesuffix("\r").split("\t", fields) for line in text.split("\n") if line.strip()]
    if not any(len(row) == fields for row in rows):
        _refuse("not_readable")
    return rows


def _dpkg(raw: bytes, distribution: str | None) -> _Rows:
    def row(parts: list[str]) -> _Row:
        if len(parts) != 5:
            raise _Unread
        package, installed, source, stated, status = parts
        state = status[1:2]
        if state in ("n", "c"):
            return _PASSED  # not there, or removed with its settings left behind
        if state not in tuple("iHUFWt"):
            raise _Unread
        name, read = _name(source), version(installed)
        if read is None or version(stated) is None:
            raise _Unread
        component = _component(product_id("deb", name, distribution), EXACT, name, stated, INSTALLED)
        return replace(component, packages=(f"{_name(package)} {read}",))

    return None, _each(_lines(raw, 5), row)


def _rpm(raw: bytes, distribution: str | None) -> _Rows:
    def row(parts: list[str]) -> _Row:
        if len(parts) != 4 or not parts[2] or not parts[3]:
            raise _Unread
        name = _name(parts[0])
        if name == "gpg-pubkey":
            return _PASSED  # a key the package manager trusts, listed among the packages
        epoch = "" if parts[1] in ("0", "", "(none)") else f"{parts[1]}:"
        stated = f"{epoch}{parts[2]}-{parts[3]}"
        return _component(product_id("rpm", name, distribution), EXACT, name, stated, INSTALLED)

    return None, _each(_lines(raw, 4), row)


# ------------------------------------------------------------------ bills of materials


def _cyclonedx(raw: bytes, _: str | None) -> _Rows:
    document = _json(raw)
    if type(document) is not dict or document.get("bomFormat") != "CycloneDX":
        _refuse("not_readable")
    if type(document.get("specVersion")) is not str or not document["specVersion"].startswith("1."):
        _refuse("version_not_read")
    made = document.get("metadata")

    def nodes() -> Iterator[Callable[[], _Row]]:
        walked = 0
        stack = [iter(_list_of(document.get("components", [])))]
        while stack:
            entry = next(stack[-1], stack)
            if entry is stack:
                stack.pop()
                continue
            walked += 1
            if walked > MAX_NODES:
                _refuse("too_many")
            yield lambda entry=entry: _cyclonedx_row(entry)
            below = entry.get("components") if type(entry) is dict else None
            if type(below) is list and below:
                stack.append(iter(below))

    return instant(made.get("timestamp")) if type(made) is dict else None, nodes()


def _cyclonedx_row(entry: Any) -> _Row:
    if type(entry) is not dict:
        raise _Unread
    if entry.get("type") == "file":
        return _PASSED
    name = _name(entry.get("name"))
    return _addressed(entry.get("purl"), name, entry.get("version"))


def _spdx(raw: bytes, _: str | None) -> _Rows:
    document = _json(raw)
    if type(document) is not dict or ("spdxVersion" not in document and "@graph" not in document):
        _refuse("not_readable")
    if not str(document.get("spdxVersion")).startswith("SPDX-2."):
        _refuse("version_not_read")

    entries = _list_of(document.get("packages", []))
    subject = _described(document, len(entries))

    def row(entry: Any) -> _Row:
        if type(entry) is not dict:
            raise _Unread
        if type(entry.get("SPDXID")) is str and entry["SPDXID"] in subject:
            return _PASSED
        references = entry.get("externalRefs", [])
        found = None
        for one in references if type(references) is list else []:
            if type(one) is dict and one.get("referenceType") == "purl":
                found = one.get("referenceLocator")
                break
        stated = entry.get("versionInfo")
        return _addressed(found, _name(entry.get("name")), None if stated == "NOASSERTION" else stated)

    made = document.get("creationInfo")
    made_at = instant(made.get("created")) if type(made) is dict else None
    return made_at, _each(entries, row)


def _described(document: dict[str, Any], packages: int) -> set[str]:
    """The packages the bill is a bill OF: the customer's own project, which is no component
    of itself. A bill that describes every package it holds sets none apart."""
    named = document.get("documentDescribes")
    found = {one for one in named if type(one) is str} if type(named) is list else set()
    said = document.get("relationships")
    for one in said if type(said) is list else []:
        if type(one) is dict and one.get("relationshipType") == "DESCRIBES" and type(one.get("relatedSpdxElement")) is str:
            found.add(one["relatedSpdxElement"])
    return found if len(found) < packages else set()


def _addressed(address: object, name: str, stated: object) -> Component:
    """A component with its package address where it gives one. The version the component
    states is taken before the one inside its address."""
    if address is None:
        return _unaddressed(name, stated, LOCKED)
    read = of_address(address)
    if read is None:
        raise _Unread
    product, inside, from_index = read
    if name[0] in "/.~" or "\\" in name or ":/" in name:
        name = product.rpartition("/")[2]  # a place on somebody's machine, where a name should be
    basis = EXACT if from_index else GUESSED
    return _component(product, basis, name, stated if version(stated) is not None else inside, LOCKED)


def _each(entries: list[Any], row: Callable[[Any], _Row]) -> Iterator[Callable[[], _Row]]:
    return (lambda entry=entry: row(entry) for entry in entries)


_READERS: Mapping[str, Callable[[bytes, str | None], _Rows]] = MappingProxyType(
    {"pip": _pip, "npm": _npm, "dpkg": _dpkg, "rpm": _rpm, "cyclonedx": _cyclonedx, "spdx": _spdx}
)
#: Every format read.
FORMATS: tuple[str, ...] = tuple(_READERS)
