"""A table of copies, read: for each made-up value that was planted, whether each copy a
workflow makes holds no more of it than the rule gives whoever reads that copy. Pure.

The table (``achilles.copy-table/1``) is written by a tool that searches a folder of
collected copies. It holds no planted value. :func:`read` takes it only where it is whole and
says one thing: a cell that contradicts its own rule, a field that reads better than its
cells, and a count its cells do not make are each refused. Nothing here searches a copy, and
nothing here says that no field leaks.
"""

from __future__ import annotations

import re
from datetime import date

FORMAT = "achilles.copy-table/1"

RULES = SHOWN, SHORTENED, HIDDEN = ("shown", "shortened", "hidden")
AS_RULED = "as the rule says"
MORE = "holds more than the rule gives"
HELD_BACK = "held back"
NOT_READ = "not read"
NOT_PLANTED = "not planted"
NO_RULE = "no rule given"
READINGS = (AS_RULED, MORE, HELD_BACK, NOT_READ, NOT_PLANTED, NO_RULE)
#: What a cell reads that says nothing of the copy.
NOT_JUDGED = (NOT_READ, NOT_PLANTED, NO_RULE)

HELD = "the rule held in every copy"
BROKEN = "a copy holds more than the rule gives"
WITHHELD = "held back in a copy whose reader may see it"
NOT_KNOWN = "not known for every copy"

MAX_FIELDS, MAX_COPIES, MAX_FILES = 200, 500, 500

_DIGEST = re.compile(r"[0-9a-f]{64}")
_TOP = {
    "format", "build", "collected_on", "plan_sha256", "fields", "copies", "named_by_no_copy", "not_looked_for",
    "counts", "said",
}


class NotATable(ValueError):
    """What was posted is no table of copies, or one that contradicts itself, and why."""


def _object(value: object, needed: set[str], where: str, more: set[str] = frozenset()) -> dict:
    if not isinstance(value, dict) or not needed <= set(value) <= needed | more:
        raise NotATable(f"{where} is an object of {', '.join(sorted(needed | more))}")
    return value


def _list(value: object, most: int, where: str, *, least: int = 1) -> list:
    if not isinstance(value, list) or not least <= len(value) <= most:
        raise NotATable(f"{where} is a list of {least} to {most}")
    return value


def _line(value: object, where: str) -> str:
    if type(value) is not str or not value.strip() or not value.isprintable():
        raise NotATable(f"{where} is one line of text")
    return value


def _whole(value: object, where: str) -> None:
    if type(value) is not int or value < 0:
        raise NotATable(f"{where} is a whole number")


def _copy(value: object, where: str) -> dict:
    copy = _object(value, {"copy", "reader", "read", "files"}, where)
    _line(copy["copy"], f"{where}: its name")
    _line(copy["reader"], f"{where}: its reader")
    if type(copy["read"]) is not bool:
        raise NotATable(f"{where}: read is true or false")
    for one in _list(copy["files"], MAX_FILES, f"{where}: files"):
        _object(one, {"file"}, f"{where}: a file", {"bytes", "sha256", "row", "why"})
        for name in {"file", "why"} & set(one):
            _line(one[name], f"{where}: a file's {name}")
        for name in {"bytes", "row"} & set(one):
            _whole(one[name], f"{where}: a file's {name}")
        if "sha256" in one and (type(one["sha256"]) is not str or not _DIGEST.fullmatch(one["sha256"])):
            raise NotATable(f"{where}: a file's sha256 is 64 of 0-9 and a-f")
    if copy["read"] and any("why" in one for one in copy["files"]):
        raise NotATable(f"{where} reads as read, and a file of it says why it was not")
    return copy


def _cell(value: object, copy: dict, planted: bool, where: str) -> dict:
    cell = _object(value, {"copy", "reader", "rule", "reads"}, where, {"how", "file", "line", "why"})
    if (cell["copy"], cell["reader"]) != (copy["copy"], copy["reader"]):
        raise NotATable(f"{where} is not of the copy that stands there in the list of copies")
    rule, reads = cell["rule"], cell["reads"]
    if (rule is not None and rule not in RULES) or reads not in READINGS:
        raise NotATable(f"{where} has a rule or a reading that is none")
    for name in {"how", "file", "why"} & set(cell):
        _line(cell[name], f"{where}: {name}")
    if cell.get("line") is not None:
        _whole(cell["line"], f"{where}: line")
    contradicts = (
        (rule is None) != (reads == NO_RULE)
        or (reads == MORE and (rule == SHOWN or not {"how", "file"} <= set(cell)))
        or (reads == HELD_BACK and rule == HIDDEN)
        or (reads == NOT_READ and "why" not in cell)
        or (reads == NOT_PLANTED and planted)
        # What was not read shows no absence. Only a value that may be shown is settled by one file.
        or (reads in (AS_RULED, HELD_BACK) and not copy["read"] and (rule, reads) != (SHOWN, AS_RULED))
    )
    if contradicts:
        raise NotATable(f"{where} reads {reads!r}, which its rule, its copy or its field contradicts")
    return cell


def field_reads(cells: list[dict]) -> str:
    """What a field reads, made of what its cells read."""
    readings = {cell["reads"] for cell in cells} - {NO_RULE}
    if MORE in readings:
        return BROKEN
    if not readings or not readings <= {AS_RULED, HELD_BACK}:
        return NOT_KNOWN
    return WITHHELD if HELD_BACK in readings else HELD


def counts(table: dict) -> dict[str, int]:
    """How many of each, made of the cells."""
    cells = [cell for row in table["fields"] for cell in row["copies"]]
    return {
        "fields": len(table["fields"]),
        "fields_seen_planted": sum(row["planted"] for row in table["fields"]),
        "copies_listed": len(table["copies"]),
        "copies_read": sum(copy["read"] for copy in table["copies"]),
        "copies_that_broke_a_rule": len({cell["copy"] for cell in cells if cell["reads"] == MORE}),
        **{f"cells_{word.replace(' ', '_')}": sum(cell["reads"] == word for cell in cells) for word in READINGS},
    }


def read(value: object) -> dict:
    """``value`` where it is a table that says one thing, or :class:`NotATable`."""
    table = _object(value, _TOP, "a table of copies")
    if table["format"] != FORMAT:
        raise NotATable(f"a table of copies states the format {FORMAT}")
    _line(table["build"], "build")
    try:
        if type(table["collected_on"]) is not str or date.fromisoformat(table["collected_on"]).isoformat() != table["collected_on"]:
            raise ValueError
    except ValueError:
        raise NotATable("collected_on is a date, YYYY-MM-DD") from None
    if type(table["plan_sha256"]) is not str or not _DIGEST.fullmatch(table["plan_sha256"]):
        raise NotATable("plan_sha256 is 64 of 0-9 and a-f")
    copies = [_copy(one, f"copy {n}") for n, one in enumerate(_list(table["copies"], MAX_COPIES, "copies"), 1)]
    if len({copy["copy"] for copy in copies}) != len(copies):
        raise NotATable("two copies share a name")
    rows = _list(table["fields"], MAX_FIELDS, "fields")
    seen_without_a_value = set()
    for n, row in enumerate(rows, 1):
        _object(row, {"field", "planted", "reads", "copies"}, f"field {n}")
        _line(row["field"], f"field {n}: its name")
        if type(row["planted"]) is not bool:
            raise NotATable(f"field {n}: planted is true or false")
        if len(_list(row["copies"], MAX_COPIES, f"field {n}: copies")) != len(copies):
            raise NotATable(f"field {n} has a cell for each copy listed, and no other")
        cells = [_cell(cell, copy, row["planted"], f"field {n}, copy {m}")
                 for m, (cell, copy) in enumerate(zip(row["copies"], copies, strict=True), 1)]
        if row["reads"] != field_reads(cells):
            raise NotATable(f"field {n} does not read what its cells make")
        if not row["planted"]:
            # A value that is there is seen, whether or not the owner's answer shows it.
            seen_without_a_value |= {
                cell["copy"] for cell in cells
                if cell["reads"] in (AS_RULED, HELD_BACK) and (cell["rule"], cell["reads"]) != (SHOWN, AS_RULED)}
    if len({row["field"] for row in rows}) != len(rows):
        raise NotATable("two fields share a name")
    # The owner's own answer alone is judged on a value nobody saw planted.
    if len(seen_without_a_value) > 1:
        raise NotATable("a value that was never seen planted is judged in more than one copy")
    for name in ("named_by_no_copy", "not_looked_for", "said"):
        for one in _list(table[name], 10_000, name, least=0):
            _line(one, name)
    if table["counts"] != counts(table):
        raise NotATable("the counts are not what the cells make")
    return table
