"""The one spelling of a product id, so that a list and an advisory can be compared.

A product id is a package address with no version (``pkg:pypi/requests``,
``pkg:npm/%40scope/name``, ``pkg:golang/example.org/mod``, ``pkg:deb/debian/openssl``) or
``other:<vendor>/<product>``. It is the spelling Mythos-Core's advisory format holds its
products to. Two spellings of one package come to one id: Python's names are folded as its
index folds them, a character a segment cannot hold is percent-encoded in one way, and
whatever an address carries after the name (a version, where it was fetched from) is taken
off. A text that cannot be made into one gives ``None``, never a near miss.

Every function here reads a text of a bounded length and takes time that follows it. Pure.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, unquote

MAX_PRODUCT_ID = 300
MAX_VERSION = 128
#: The longest name an id is made from.
MAX_NAME = 2_000

_KIND = re.compile(r"[a-z][a-z0-9.+-]*")
_RUN = re.compile(r"[-_.]+")
_INSTANT = re.compile(r"(\d{4}-\d{2}-\d{2})[Tt](\d{2}:\d{2}:\d{2})(\.\d{1,9}|)(Z|z|[+-]\d{2}:\d{2})", re.ASCII)


def product_id(kind: str, name: str, space: str | None = None) -> str | None:
    """The id of ``name`` among products of ``kind``, or None. ``name`` may hold its own
    slashes (npm's scope, a Go module's path); ``space`` stands before it: a distribution, a
    vendor."""
    if any(type(part) is not str or len(part) > MAX_NAME for part in (kind, name, space or "")):
        return None
    if kind != "other" and not _KIND.fullmatch(kind):
        return None
    if kind in ("pypi", "cargo") and "/" in name:
        return None
    if kind == "npm" and "/" in name and (name[0] != "@" or name.count("/") > 1):
        return None
    if kind == "pypi":
        name = _RUN.sub("-", name).lower()
    parts = [*(space.split("/") if space is not None else []), *name.split("/")]
    if any(not part.strip() or part in (".", "..") or not part.isprintable() for part in parts):
        return None
    if kind == "other" and len(parts) != 2:
        return None
    path = "/".join(quote(part, safe="+") for part in parts)
    made = f"other:{path}" if kind == "other" else f"pkg:{kind}/{path}"
    return made if len(made) <= MAX_PRODUCT_ID else None


#: What an address says beside the package when it did not come from the package's own index.
_FROM_ELSEWHERE = ("vcs_url", "download_url", "repository_url")


def of_address(address: object) -> tuple[str, str | None, bool] | None:
    """The product id a package address holds, the version it states or None, and whether it
    says the package came from its own index. What follows ``?`` is looked at for that alone:
    it can hold a path on the machine that wrote it, or an address with a login in it."""
    if type(address) is not str:
        return None
    scheme, colon, rest = address.partition(":")
    if scheme.lower() != "pkg" or not colon:
        return None
    rest, _, beside = rest.partition("#")[0].partition("?")
    from_index = not any(one.partition("=")[0].lower() in _FROM_ELSEWHERE for one in beside.split("&"))
    rest = rest.strip("/")
    kind, slash, path = rest.partition("/")
    folder, _, last = path.rpartition("/")
    last, at, stated = last.rpartition("@") if "@" in last[1:] else (last, "", "")
    # An "@" anywhere but before the version or a scope is a login in an address, not a name.
    if not slash or not last or any("@" in part[1:] for part in (*folder.split("/"), last)):
        return None
    path = f"{folder}/{last}" if folder else last
    made = product_id(kind.lower(), "/".join(unquote(part) for part in path.split("/")))
    return None if made is None else (made, version(unquote(stated)) if at else None, from_index)


def version(text: object) -> str | None:
    """A version as written, or None for a text that is not one: nothing, more than one
    line, longer than a version is, or a path or an address where a version should stand,
    which can hold a login: it is dropped and never kept."""
    if type(text) is not str or not 0 < len(text) <= MAX_VERSION:
        return None
    if text != text.strip() or not text.isprintable() or any(mark in text for mark in "/\\@"):
        return None
    return text


def folded(product: str) -> str:
    """What two ids that only look alike have in common."""
    return _RUN.sub("-", product).casefold()


def instant(text: object) -> str | None:
    """An RFC 3339 instant in the core's spelling (UTC, six digits after the second), or
    None. Digits after the sixth are cut, never rounded up."""
    if type(text) is not str or len(text) > 40:
        return None
    read = _INSTANT.fullmatch(text)
    if read is None:
        return None
    day, clock, fraction, zone = read.groups()
    try:
        at = datetime.strptime(f"{day}T{clock}", "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
        if zone not in ("Z", "z"):
            away = timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
            at = at - away if zone[0] == "+" else at + away
    except (ValueError, OverflowError):
        return None
    at = at.replace(microsecond=int(fraction[1:7].ljust(6, "0")))
    return at.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if at.year >= 1000 else None
