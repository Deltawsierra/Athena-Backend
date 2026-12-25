"""One stored form for a list and for a reading: canonical JSON, packed, and bounded.

An insert holds SQLite's one write lock for as long as its bytes take to write, and a stop
needs that lock. So what a row holds is spelled and packed before any transaction opens, and
is refused over :data:`MAX_PACKED`. A list of 20,000 components is about 3 MB as text and
half a megabyte packed. A stop is timed against rows of the largest size in
``tests/test_a_component_list_and_an_advisory_copy_are_kept_as_they_came.py``.
"""

from __future__ import annotations

import hashlib
import json
import zlib
from typing import Any

#: The most bytes one row holds, packed.
MAX_PACKED = 1024 * 1024
#: The most a row is unpacked to. A row that says it is more is damaged.
MAX_UNPACKED = 64 * 1024 * 1024


class TooLarge(ValueError):
    """The value is over what one row may hold."""


def spelled(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest_of(value: object) -> str:
    """SHA-256 over the canonical JSON of ``value``."""
    return "sha256:" + hashlib.sha256(spelled(value)).hexdigest()


def pack(value: object) -> bytes:
    text = spelled(value)
    packed = zlib.compress(text)
    if len(text) > MAX_UNPACKED or len(packed) > MAX_PACKED:
        raise TooLarge("more than one row holds")
    return packed


def unpack(packed: bytes | memoryview) -> Any:
    reader = zlib.decompressobj()
    text = reader.decompress(bytes(packed), MAX_UNPACKED)
    if not reader.eof:
        raise TooLarge("the row does not end within its bound")
    return json.loads(text)
