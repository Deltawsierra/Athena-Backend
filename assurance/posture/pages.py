"""Whether a posture answer is the whole of what was asked for, and its next page when not.

A list API answers one page at a time and marks the answer when there are more. Read as
if it were the whole, a first page with nothing wrong on it is a pass that nobody
observed. So every answer a posture read takes is asked two things here: whether it says
there are more, and, where it does, what the next request must carry.

The marks are the providers' own, as their public documentation gives them. A posture
source may pass an answer on as its provider made it, so each is looked for whatever the
domain:

========================================  =============================================
in the answer                             the next request carries
========================================  =============================================
``NextToken`` / ``nextToken`` (EC2, ACM,   the same name
Secrets Manager, CloudFormation)
``Marker``, with ``IsTruncated`` (IAM) or  ``Marker``
alone (RDS)
``NextMarker``, with ``Truncated`` (KMS)   ``Marker``
or alone (Elastic Load Balancing)
``ContinuationToken`` (S3 ListBuckets),    ``continuation-token``
``NextContinuationToken`` (S3 objects)
``nextPageToken`` (Google Cloud)           ``pageToken``
``nextLink`` / ``@odata.nextLink`` (Azure)  the link's own query
``Link: <...>; rel="next"`` (GitHub,       the link's own query
GitLab)
``X-Next-Page`` (GitLab)                   ``page``
========================================  =============================================

A link is never followed as a link: only its query is sent, to the resource the read was
already of, so an answer cannot send the binding's credential to another address.

An answer that says there are more in a way this module cannot follow (a cursor of a name
it does not know, a flag with no mark beside it), or that states a total it does not
reach, or gives a full page of a stated size and says nothing about the end, is not the
whole either.

An answer that says nothing of the kind has not said that it is the whole. A source says it
with a mark that is null or empty, a flag, a ``Link`` header with no next page, or a total
that was reached; after a page that carried a mark, a page without one is the end too, as
the providers above document it. A source that keeps no marks says ``"complete": true``.

Pure: it reads an answer and opens no connection. No value of a mark is ever put in a
report: a token may be a credential of its own.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .reading import ACCESS_KEY, join_access

#: Each continuation token whose documentation names the request parameter it goes back
#: in, by its name without case or punctuation. None: the parameter is the token's name.
_TOKENS: dict[str, str | None] = {
    "nexttoken": None,
    "marker": "Marker",
    "nextmarker": "Marker",
    "continuationtoken": "continuation-token",
    "nextcontinuationtoken": "continuation-token",
    "nextpagetoken": "pageToken",
}
#: Names an answer may carry on its last page too: the request's own token given back, or
#: the cursor of the page itself. Beside a flag that says the list ended, none is a mark.
_ECHOED = frozenset({"marker", "continuationtoken", "endcursor"})
#: The address of the next page.
_LINKS = frozenset({"next", "nextlink", "odatanextlink", "nexturl", "nextpageurl", "nexthref"})
#: Names that say there are more and that no documentation read here says how to follow.
_CURSORS = frozenset({
    "nextcursor", "endcursor", "nextpage", "nextoffset", "nextrecordsurl", "nextkey", "nextpagekey",
    "lastevaluatedkey", "nextposition",
})
#: Flags that are true when the answer was cut short, and flags that are false then.
_CUT = frozenset({
    "istruncated", "truncated", "hasmore", "hasnext", "hasnextpage", "moreresults", "moreavailable",
    "incomplete", "incompleteresults", "partial", "ispartial",
})
_WHOLE = frozenset({"complete", "iscomplete", "islast", "islastpage"})
#: How many there are in all, and how many one page holds.
_TOTALS = frozenset({"total", "totalcount", "totalresults", "totalitems", "totalsize"})
_SIZES = frozenset({"perpage", "pagesize", "limit", "maxresults", "maxitems", "maxrecords", "maxkeys", "maxbuckets"})
#: The objects an answer may keep its paging in.
_WRAPPERS = frozenset({"pageinfo", "pagination", "paging", "page", "meta", "metadata", "links"})
_STATEMENTS = frozenset({*_TOKENS, *_LINKS, *_CURSORS, *_CUT, *_WHOLE, *_TOTALS, *_SIZES})

_LINK = re.compile(r"<([^>]*)>([^<]*)")
_REL = re.compile(r"\brel\s*=\s*(?:\"([^\"]*)\"|([^\s;,\"]+))", re.IGNORECASE)


def _name(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def is_statement(key: Any) -> bool:
    """Whether ``key`` of an answer is about its paging, not about what was asked."""
    return _name(key) in _STATEMENTS or _name(key) in _WRAPPERS


def _statements(body: Mapping) -> Iterator[tuple[str, str, Any]]:
    """Every ``(name, as spelled, value)`` the answer states of its own paging, at its top
    level and in the objects paging is kept in."""
    for key, value in body.items():
        name = _name(key)
        if name in _STATEMENTS:
            yield name, str(key), value
        if name in _WRAPPERS and isinstance(value, Mapping):
            yield from ((_name(k), str(k), v) for k, v in value.items() if _name(k) in _STATEMENTS)


def flag(value: Any) -> bool | None:
    """A flag's value, or None for one that says neither."""
    if isinstance(value, str):
        value = {"true": True, "false": False}.get(value.strip().lower())
    return value if isinstance(value, bool) else None


def _count(value: Any) -> int | None:
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _header(headers: Any, name: str) -> str | None:
    """A header's text whatever the case of its name; None when the answer has none."""
    if not isinstance(headers, Mapping):
        return None
    return next((str(value) for key, value in headers.items() if str(key).lower() == name), None)


def _query(link: Any) -> dict | None:
    """The query of a link, as request parameters; None for one that has none."""
    try:
        found = parse_qs(urlsplit(link).query, keep_blank_values=True) if isinstance(link, str) else {}
    except ValueError:
        return None
    return {key: values[0] if len(values) == 1 else values for key, values in found.items()} or None


@dataclass(frozen=True)
class Said:
    """What one answer says of the rest: ``more``, whether it says there are more;
    ``follow``, the parameters the next request adds, or None when it says nothing this
    module can follow; ``ended``, whether it says the list ended; ``total`` and ``size``,
    how many it says there are in all and on a page, where it does."""

    more: bool = False
    follow: dict | None = None
    ended: bool = False
    total: int | None = None
    size: int | None = None


def said(body: Mapping, headers: Any = None, status: int = 200) -> Said:
    """What the answer ``body`` (with ``headers`` and ``status``) says of the rest."""
    stated = list(_statements(body))
    # Whether each flag says the answer was cut. One that is there and says neither yes nor
    # no does not say that the list ended.
    flags = [
        flag(value) is not (name in _WHOLE)
        for name, _, value in stated if (name in _CUT or name in _WHOLE) and value is not None
    ]
    cut = True in flags or status == 206
    ended = bool(flags) and not cut

    follows: list[dict | None] = []
    link = _header(headers, "link")
    if link is not None:
        targets = [
            target for target, rest in _LINK.findall(link)
            if any("next" in (quoted or bare).lower().split() for quoted, bare in _REL.findall(rest))
        ]
        follows += [_query(target) for target in targets]
        ended = ended or not targets
    page = _header(headers, "x-next-page")
    if page is not None:
        follows += [{"page": page.strip()}] if page.strip() else []
        ended = ended or not page.strip()
    for name, spelled, value in stated:
        if name not in _TOKENS and name not in _LINKS and name not in _CURSORS:
            continue
        if value is None or value is False or value == "" or (name in _ECHOED and ended):
            # The documented way to say that nothing follows: the mark is null or empty.
            ended = True
        elif name in _TOKENS:
            follows.append({_TOKENS[name] or spelled: value} if isinstance(value, str | int) else None)
        elif name in _LINKS:
            follows.append(_query(value.get("href") if isinstance(value, Mapping) else value))
        else:
            follows.append(None)

    totals = [_count(value) for name, _, value in stated if name in _TOTALS]
    totals += [_count(_header(headers, name)) for name in ("x-total", "x-total-count")]
    sizes = [_count(value) for name, _, value in stated if name in _SIZES]
    return Said(
        more=bool(follows) or cut,
        follow=next((one for one in follows if one), None),
        ended=ended and not follows and not cut,
        total=max((n for n in totals if n is not None), default=None),
        size=max((n for n in sizes if n), default=None),
    )


def rows(body: Mapping) -> dict[str, int]:
    """How many each list of an answer holds, by its name."""
    return {str(key): len(value) for key, value in body.items() if isinstance(value, list) and not is_statement(key)}


def short_of(body: Mapping, last: Said, total: int | None, followed: bool) -> str:
    """Why ``body``, every page of an answer put together, is still not shown to be the
    whole, or blank. ``last`` is what its last page says, ``total`` the most any page said
    there are, and ``followed`` whether a page after the first was read."""
    held = rows(body)
    if total is not None and any(count < total for count in held.values()):
        return f"the answer says there are {total}, and {min(held.values())} were read"
    if total is None and not last.ended and not followed and last.size and any(n >= last.size for n in held.values()):
        return f"it holds a full page of {last.size}, and the answer does not say whether there are more"
    return ""


def reached(body: Mapping, total: int | None) -> bool:
    """Whether the answer states a total and every list of it holds as many."""
    held = rows(body)
    return total is not None and bool(held) and all(count >= total for count in held.values())


def lists(body: Mapping) -> dict[str, list]:
    """The lists of one page that hold something: two pages with the same ones are one page."""
    return {str(key): value for key, value in body.items() if isinstance(value, list) and value and not is_statement(key)}


class Rows(list):
    """A list of an answer read a page at a time. ``without``: how many of the pages read
    had no such list, or a null one. What such a page would have listed is not known."""

    def __init__(self, rows: list, without: int = 0) -> None:
        super().__init__(rows)
        self.without = without


def opened(page: Mapping) -> dict:
    """The first page, as the answer the pages after it are joined to."""
    return {key: Rows(value) if isinstance(value, list) else value for key, value in page.items()}


def join(body: dict, page: Mapping, before: int) -> bool:
    """Add ``page`` to ``body``, the ``before`` pages read before it: its lists after
    theirs, and what they did not say. False when the two do not fit: a list where the
    other has something else, or a yes where the other says no."""
    for key, held in body.items():
        if isinstance(held, Rows) and page.get(key) is None:
            held.without += 1
    for key, value in page.items():
        held = body.get(key)
        if is_statement(key) or value is None:
            continue
        if key == ACCESS_KEY:
            body[key] = join_access(held, value)
        elif held is None:
            body[key] = Rows(value, without=before) if isinstance(value, list) else value
        elif isinstance(held, list) and isinstance(value, list):
            held.extend(value)
        elif isinstance(held, list) or isinstance(value, list):
            return False
        elif (isinstance(held, bool) or isinstance(value, bool)) and held != value:
            return False
    return True
