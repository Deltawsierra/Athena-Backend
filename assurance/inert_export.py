"""Finding text is data in every export (item 55, the backend half).

A finding's title, a target's name, an engine's message: each is text a target or an
engine chose, and so hostile input to whatever renders it. Every export writes it as
text and nothing else:

- **A spreadsheet cell** (:func:`csv_cell`, :func:`write_csv`): a cell whose text starts
  -- after any leading spaces -- with ``=``, ``+``, ``-``, ``@``, a tab or a carriage
  return is a formula to a spreadsheet; it is written with a leading ``'``, which a
  spreadsheet shows as text. Every cell is quoted, and a quote inside one doubled, so a
  comma, a quote or a line break in a value never adds a column or a row. Any CSV or
  spreadsheet export writes through these, and nothing else here writes CSV
  (``tests/test_every_export_treats_finding_text_as_data.py``).
- **A file name and a response header** (:func:`disposition`, :func:`header_text`): a
  download is named from ids, never from finding text, in a name of letters, digits,
  ``.``, ``_`` and ``-``; a header that must say a text (an e-mail's subject) says it on
  one line, every control character and line break a space, so no target name can add
  a header.
- **JSON** carries text as text: a JSON export is ``json`` of the value, never markup
  made of it.

Pure functions; no I/O. Nothing here is on a stop path.
"""

from __future__ import annotations

import csv
import io
import re

#: What makes a spreadsheet read a cell as a formula, as its first character.
FORMULA_LEADS = ("=", "+", "-", "@", "\t", "\r")
#: Every character a header line may not carry: C0 and C1 controls, DEL, and the
#: Unicode line and paragraph separators.
_HEADER_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")
_FILENAME_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")
MAX_HEADER = 200
MAX_FILENAME = 120


def csv_cell(value) -> str:
    """``value`` as a spreadsheet cell's text: ``""`` for None, and a leading ``'`` on
    one a spreadsheet would read as a formula."""
    text = "" if value is None else str(value)
    if text.startswith(FORMULA_LEADS) or text.lstrip(" ").startswith(FORMULA_LEADS):
        return "'" + text
    return text


def write_csv(header, rows) -> str:
    """A CSV document of ``header`` and ``rows``: every cell through :func:`csv_cell`,
    every cell quoted, records ended ``\\r\\n``. A row of the wrong width is refused: a
    value never moves a column."""
    width = len(header)
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow([csv_cell(cell) for cell in header])
    for row in rows:
        row = list(row)
        if len(row) != width:
            raise ValueError(f"a row of {len(row)} cells under a header of {width}")
        writer.writerow([csv_cell(cell) for cell in row])
    return out.getvalue()


def header_text(value, limit: int = MAX_HEADER) -> str:
    """``value`` as one header line: every control character and line break a space,
    at most ``limit`` characters."""
    text = _HEADER_UNSAFE.sub(" ", "" if value is None else str(value))
    return text if len(text) <= limit else text[: limit - 3] + "..."


def filename(stem, extension: str) -> str:
    """A download's file name from ``stem`` (an id): letters, digits, ``.``, ``_`` and
    ``-`` only, every other character ``_``; ``export`` when nothing is left."""
    safe = _FILENAME_UNSAFE.sub("_", "" if stem is None else str(stem)).strip("._") or "export"
    return f"{safe[:MAX_FILENAME]}.{_FILENAME_UNSAFE.sub('', extension)}"


def disposition(stem, extension: str, *, inline: bool = False) -> str:
    """A ``Content-Disposition`` value naming the download :func:`filename` gives."""
    return f'{"inline" if inline else "attachment"}; filename="{filename(stem, extension)}"'
