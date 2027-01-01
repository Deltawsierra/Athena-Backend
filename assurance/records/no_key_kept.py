"""A text that holds no key: what every record that speaks of a key takes its texts through.

A key is known here by the name it goes by. A text that looks like a key, like a part of one, or
like the digest of one is refused, is not stored and is not said back. A digest is refused too: a
short key can be found again from its digest by trying every one. The check knows the common forms
and long mixed strings; it can miss one, so a person still reads what they post.

A text that is not stored here and only leaves, as a finding's does, is not refused: each such value
is taken out of it (:func:`taken_out`).
"""

from __future__ import annotations

import re

from .refusals import RecordRefused
from .repair_plans import _text as plain_text

#: What is kept in place of a key, as every list of keys says it.
KEPT = ("Of a key only the name it goes by, who issued it, where it is used, and what was done and answered are kept. "
        "No key, no part of one and no digest of one is stored or shown.")
_FORMS = r"(?:[spr]k[-_]|gh[opsur]_|github_pat_|glpat-|xox[abeprs]-|hf_|npm_|AKIA|ASIA|AIza|eyJ)"
_CUT = r"(?:\.{3}|…|\*{2,})"
#: The forms keys commonly have, a long run of capitals, small letters and digits together, one
#: with its middle left out, and a digest, whole or cut.
_A_VALUE = re.compile(
    rf"-----BEGIN|(?<![A-Za-z0-9]){_FORMS}(?=[A-Za-z_-]*[0-9])[A-Za-z0-9_-]{{12,}}"
    r"|(?<![A-Za-z0-9])(?=[A-Za-z0-9+_=-]*[a-z])(?=[A-Za-z0-9+_=-]*[A-Z])(?=[A-Za-z0-9+_=-]*[0-9])[A-Za-z0-9+_=]{20,}"
    r"|(?<![A-Za-z0-9])[0-9a-fA-F]{32,}"
    rf"|(?<![A-Za-z0-9]){_FORMS}[A-Za-z0-9_-]{{0,40}}{_CUT}"
    rf"|{_CUT}(?=[A-Za-z]{{0,12}}[0-9])[A-Za-z0-9]{{2,12}}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])(?:md5|sha-?[0-9]{1,3}):[0-9a-fA-F]{4,}")

#: A private key with its block, to its end or to the end of the text.
_A_BLOCK = re.compile(r"-----BEGIN[^\n]{0,80}-----.*?(?:-----END[^\n]{0,80}?-----|\Z)", re.DOTALL)
TAKEN_OUT = "[redacted]"


def taken_out(text: str) -> str:
    """``text`` with :data:`TAKEN_OUT` in place of each value that looks like a key, as far as its
    form shows."""
    return _A_VALUE.sub(TAKEN_OUT, _A_BLOCK.sub(TAKEN_OUT, text))


def text_of(value: object, what: str, most: int = 1000) -> str:
    """A text that holds no key's value, as far as its form shows."""
    said = plain_text(value, what, most)
    if _A_VALUE.search(said):
        raise RecordRefused(
            "looks_like_a_key", f"{what} looks as if it holds a key. Give the name it goes by. Nothing was stored, and what "
            "was sent is not said back. If it was a real key, treat it as seen by others")
    return said
