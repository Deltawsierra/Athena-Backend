#!/usr/bin/env python3
"""Count the people in several exports, each of them once, and say how they were told apart.

    python count_people.py --source crm=crm.csv:customer_id,email \\
                           --source mail=mail.csv:email \\
                           --missing "call recordings=no export yet" > count.json

It needs Python 3.9 or later and nothing else. It asks no network, writes no file, and prints
one JSON document: counts, the names you gave the sources, and the digest of each file. No
identifier leaves it: each is turned into a digest under a key that is made for this one run
and thrown away, and none is printed.

A source is a name, a CSV file with a header line, and the columns that tell a person apart.
Two rows are one person where they share an identifier in a column of the same name, straight
or through other rows: a row with a customer number and an e-mail address ties the two. Before
that, spaces around an identifier are taken off and letters are made small. Nothing else is
guessed: no name is compared, and two spellings of one number are two people.

What it cannot know it says:

* ``at_least`` and ``at_most``. Where one source has customer numbers and another has only
  e-mail addresses, and no row has both, nobody can say which are the same person. At most is
  everybody told apart, and at least is the most people any one column tells apart.
* rows that name nobody: every column named for them is empty or says so ("none", "n/a").
* the sources you name with ``--missing``, each with why.

``most_rows_of_one_person`` is there to look at: a very large one is usually a shared address
or a filler value, and then the count is too low.

Exit status: 0 counted, 2 a file or an argument could not be read, and nothing was printed.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import io
import json
import secrets
import sys
import unicodedata

SCHEMA = "mythos.people-count/1"
#: What a cell says where it names nobody, in small letters.
NOBODY = frozenset({"", "-", "--", "?", "0", "n/a", "na", "none", "null", "nil", "unknown", "anonymous"})
MOST_SOURCES = 50


class Unreadable(Exception):
    pass


class _People:
    """Who is who: each row and each identifier, joined where they meet."""

    def __init__(self):
        self.above: list[int] = []
        self.known: dict[tuple[str, bytes], int] = {}

    def new(self) -> int:
        self.above.append(len(self.above))
        return len(self.above) - 1

    def top(self, one: int) -> int:
        while self.above[one] != one:
            self.above[one] = self.above[self.above[one]]
            one = self.above[one]
        return one

    def join(self, one: int, other: int) -> None:
        one, other = self.top(one), self.top(other)
        if one != other:
            self.above[max(one, other)] = min(one, other)


def _named(argument: str) -> tuple[str, str, list[str]]:
    name, equals, rest = argument.partition("=")
    path, colon, columns = rest.rpartition(":")
    wanted = [each.strip() for each in columns.split(",") if each.strip()]
    if not (name.strip() and equals and path and colon and wanted):
        raise Unreadable(f"{argument!r} is not NAME=FILE.csv:COLUMN[,COLUMN]")
    return name.strip(), path, wanted


def _why(argument: str) -> dict:
    name, equals, why = argument.partition("=")
    if not (name.strip() and equals and why.strip()):
        raise Unreadable(f"{argument!r} is not NAME=WHY")
    return {"name": name.strip(), "why": why.strip()}


class _Digested(io.RawIOBase):
    """A file that is digested as it is read, so that what is counted is what is named."""

    def __init__(self, handle):
        self.handle, self.seen = handle, hashlib.sha256()

    def readable(self):
        return True

    def readinto(self, into):
        part = self.handle.read(len(into))
        self.seen.update(part)
        into[: len(part)] = part
        return len(part)


def _rows(path: str, name: str, wanted: list[str], seen: list):
    """The identifiers of each row: one for each column wanted, or None where it has none."""
    try:
        with open(path, "rb") as handle:
            digested = _Digested(handle)
            text = io.TextIOWrapper(io.BufferedReader(digested, 1 << 20), encoding="utf-8-sig", newline="")
            reader = csv.reader(text, strict=True)
            header = [each.strip() for each in next(reader, [])]
            lost = [each for each in wanted if header.count(each) != 1]
            if lost:
                raise Unreadable(f"{name}: the header has not one column {lost[0]!r}")
            places = [header.index(each) for each in wanted]
            for row in reader:
                if row:
                    if len(row) != len(header):
                        raise Unreadable(f"{name}, line {reader.line_num}: not as many cells as columns")
                    yield [_identifier(row[place]) for place in places]
            seen.append(digested.seen.hexdigest())
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise Unreadable(f"{name} could not be read: {type(exc).__name__}") from None


def _identifier(cell: str) -> str | None:
    said = unicodedata.normalize("NFKC", cell).strip().casefold()
    return None if said in NOBODY else said


def count(sources: list[tuple[str, str, list[str]]], missing: list[dict]) -> dict:
    """The count of the people in ``sources``."""
    if not 1 <= len(sources) <= MOST_SOURCES or len(missing) > MOST_SOURCES:
        raise Unreadable(f"name 1 to {MOST_SOURCES} sources")
    names = [each[0] for each in sources] + [each["name"] for each in missing]
    if len(names) != len(set(names)):
        raise Unreadable("two sources have one name")
    key, people = secrets.token_bytes(32), _People()
    read, rows_of = [], []
    for name, path, wanted in sources:
        seen: list[str] = []
        rows, nobody, mine = 0, 0, []
        for identifiers in _rows(path, name, wanted, seen):
            rows += 1
            held = [(column, said) for column, said in zip(wanted, identifiers) if said is not None]
            if not held:
                nobody += 1
                continue
            first = None
            for column, said in held:
                mark = (column, hashlib.blake2b(said.encode("utf-8"), key=key, digest_size=16).digest())
                one = people.known.get(mark)
                if one is None:
                    one = people.known[mark] = people.new()
                if first is None:
                    first = one
                else:
                    people.join(first, one)
            mine.append(first)
        read.append({
            "name": name, "sha256": seen[0], "told_apart_by": wanted, "rows": rows, "rows_that_name_nobody": nobody,
        })
        rows_of.append(mine)
    everybody: dict[int, int] = {}
    for source, mine in zip(read, rows_of):
        theirs = set()
        for one in mine:
            top = people.top(one)
            theirs.add(top)
            everybody[top] = everybody.get(top, 0) + 1
        source["people"] = len(theirs)
    by_column: dict[str, set[int]] = {}
    for (column, _digest), one in people.known.items():
        by_column.setdefault(column, set()).add(people.top(one))
    in_sources = sum(source["people"] for source in read)
    return {
        "schema": SCHEMA,
        "counted_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "sources": read,
        "missing": missing,
        "doubles": {
            "within_a_source": sum(s["rows"] - s["rows_that_name_nobody"] - s["people"] for s in read),
            "between_sources": in_sources - len(everybody),
            "most_rows_of_one_person": max(everybody.values(), default=0),
        },
        "people": {"at_least": max((len(each) for each in by_column.values()), default=0), "at_most": len(everybody)},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", action="append", required=True, metavar="NAME=FILE.csv:COLUMN[,COLUMN]")
    parser.add_argument("--missing", action="append", default=[], metavar="NAME=WHY")
    args = parser.parse_args(argv)
    try:
        counted = count([_named(each) for each in args.source], [_why(each) for each in args.missing])
    except Unreadable as exc:
        print(f"NOT COUNTED: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(counted, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
