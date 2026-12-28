"""Text that people typed, before it leaves the house in a report.

A title or a note can hold a credential that somebody pasted by mistake. The reports of
section 50 go to an insurer, a board or an authority, so what looks like one is replaced by a
mark that everybody sees, as the packet for a vendor does. A name, an address or a figure stays."""
from __future__ import annotations

import re
from collections.abc import Mapping

MARK = "[taken out: it looks like a credential]"
_CREDENTIALS = (
    re.compile(r"\b(?:api[_-]?key|secret|token|password|authorization)\b\s{0,8}[:=]\s{0,8}(?:(?:Bearer|Basic)\s{1,8})?\S+", re.IGNORECASE),
    re.compile(r"\bBearer\s{1,8}\S+", re.IGNORECASE),
    re.compile(r"\b(?:sk|pk|ghp|gho|xox[baprs])[-_][A-Za-z0-9_-]{4,}", re.IGNORECASE),
)


def without_credentials(value):
    """``value`` (a document of mappings, lists and texts) with every such text marked."""
    if isinstance(value, str):
        for shape in _CREDENTIALS:
            value = shape.sub(MARK, value)
        return value
    if isinstance(value, Mapping):
        return {key: without_credentials(one) for key, one in value.items()}
    if isinstance(value, list | tuple):
        return [without_credentials(one) for one in value]
    return value
