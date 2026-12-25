#!/usr/bin/env python3
"""List the field names of an export you made yourself, and leave its values where they are.

    python export_fields.py customers.csv
    python export_fields.py customers.json          # one list of records
    python export_fields.py customers.jsonl         # one record to a line
    python export_fields.py customers.csv --encoding cp1252 --delimiter ';'

Run it on your own machine, on a file you exported from a supplier. It needs only Python,
opens only that file and sends nothing anywhere. It prints the names, the number of rows,
and the file's sha256, as the ``fields`` and ``export`` of one copy of a supplier's sheet
(``POST /api/assurance/deployments/<uuid>/supplier-sheets/``).

A name that reads like a value (an address, a long number, a date) is refused, and the
message says where it stands and not what it is. That does not catch everything: where a
table has no line of names and its first record is plain words, or where records are kept
under people's names, those words are printed as names. So read the list before you pass
it on.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import json
import pathlib
import re
import sys

MAX_FIELDS = 200
MAX_JSON_BYTES = 200 * 1024 * 1024
_FIVE_DIGITS = re.compile(r"[0-9]{5}")


READ_IT = "Read these names before you pass them on. If one of them is a person or a value, the file has no line of names."


class Refused(ValueError):
    """The file was not read, and why, with nothing of what it holds."""


def names_a_field(name: object) -> bool:
    """The rule ``assurance.records.suppliers.names_a_field`` keeps, written again here so
    that this file runs on its own."""
    return (
        type(name) is str and 1 <= len(name) <= 64 and name.isprintable() and name == name.strip()
        and (name[0].isalpha() or name[0] == "_") and "@" not in name and _FIVE_DIGITS.search(name) is None
    )


def _checked(names: list[str]) -> list[str]:
    if not 1 <= len(names) <= MAX_FIELDS:
        raise Refused(f"it has {len(names)} fields, and a sheet takes 1 to {MAX_FIELDS}")
    for place, name in enumerate(names, 1):
        if not names_a_field(name):
            raise Refused(f"field number {place} does not read as a name. If the file has no line of names, add one and run this again")
    if len(set(names)) != len(names):
        raise Refused("two of its fields have the same name. Rename one and run this again")
    return names


def of_csv(path: pathlib.Path, encoding: str, delimiter: str | None) -> tuple[list[str], int]:
    with path.open(encoding=encoding, newline="") as file:
        first = file.readline()
        file.seek(0)
        cut = delimiter or max(",;\t|", key=first.count)
        rows = csv.reader(file, delimiter=cut)
        names = [name.strip() for name in next(rows, [])]
        return _checked(names), sum(1 for row in rows if row)


def _walk(value: object, at: str, names: dict[str, None], depth: int = 0) -> None:
    if depth > 20:
        raise Refused("its records are nested more than 20 deep")
    if isinstance(value, dict) and value:
        for name, inner in value.items():
            if not names_a_field(name):
                raise Refused("one of its records has a name that reads like a value, so it was not listed")
            _walk(inner, f"{at}.{name}" if at else name, names, depth + 1)
    elif isinstance(value, list) and any(isinstance(one, (dict, list)) for one in value):
        for one in value:
            _walk(one, f"{at}[]", names, depth + 1)
    elif at:
        names[at] = None


def of_json(path: pathlib.Path, encoding: str, lines: bool) -> tuple[list[str], int]:
    if not lines and path.stat().st_size > MAX_JSON_BYTES:
        raise Refused(f"it is larger than {MAX_JSON_BYTES} bytes. Export it with one record to a line, as .jsonl")
    names: dict[str, None] = {}
    count = 0
    with path.open(encoding=encoding) as file:
        records = (json.loads(line) for line in file if line.strip()) if lines else json.load(file)
        if not lines and not isinstance(records, list):
            raise Refused("it is not one list of records")
        for record in records:
            if not isinstance(record, dict):
                raise Refused(f"record {count + 1} is not a record with named fields")
            _walk(record, "", names)
            count += 1
    return _checked(list(names)), count


def read(path: pathlib.Path, encoding: str = "utf-8-sig", delimiter: str | None = None) -> dict:
    kind = path.suffix.lower()
    try:
        if kind in (".json", ".jsonl", ".ndjson"):
            names, rows = of_json(path, encoding, lines=kind != ".json")
        else:
            names, rows = of_csv(path, encoding, delimiter)
        with path.open("rb") as file:
            whole = hashlib.file_digest(file, "sha256").hexdigest()
    except UnicodeDecodeError:
        raise Refused(f"it is not written in {encoding}. Name its encoding with --encoding, for example cp1252") from None
    except json.JSONDecodeError as exc:
        raise Refused(f"it is not JSON (line {exc.lineno})") from None
    except csv.Error:
        raise Refused("it cannot be read as a table") from None
    except RecursionError:
        raise Refused("its records are nested too deep") from None
    return {"fields": names, "export": {
        "name": path.name, "sha256": whole, "rows": rows, "read_on": datetime.datetime.now(datetime.UTC).date().isoformat()}}


def main(argv: list[str] | None = None) -> int:
    ask = argparse.ArgumentParser(description="List the field names of an export of your own.")
    ask.add_argument("file", type=pathlib.Path)
    ask.add_argument("--encoding", default="utf-8-sig")
    ask.add_argument("--delimiter", help="what separates the columns of a table, where it is not plain")
    given = ask.parse_args(argv)
    try:
        print(json.dumps(read(given.file, given.encoding, given.delimiter), indent=2, ensure_ascii=False))
        print(READ_IT, file=sys.stderr)
    except Refused as exc:
        print(f"Not read: {exc}.", file=sys.stderr)
        return 1
    except (OSError, LookupError, TypeError) as exc:
        print(f"Not read: the file could not be opened ({type(exc).__name__}). Look at its path, the encoding and the delimiter.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
