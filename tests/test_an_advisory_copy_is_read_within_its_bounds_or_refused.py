"""One downloaded copy of an OSV file becomes plain advisory documents, or is refused whole.

``assurance.advisories.osv`` reads a zip that came from outside. Held here:

- each bound is asked before what it bounds is read, and a copy that meets one is refused
  whole, while one exactly at it is read;
- an entry's name is read by nobody: a name that climbs out of a directory, or is a path,
  changes nothing and writes nothing;
- a range that cannot be put into the format reads "cannot be read", and a record that cannot
  is given as unread, so that neither ever turns into "nothing is published";
- what a copy takes follows its length, held by processor time, with slow code beside it to
  show that the measure sees it.

Every advisory, product and version here is invented.
"""

from __future__ import annotations

import ast
import io
import json
import random
import re
import struct
import subprocess
import sys
import time
import tracemalloc
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from assurance.advisories import osv, product_ids

REPO = Path(__file__).resolve().parent.parent
ORRERY = "pkg:pypi/orrery-core"


def _record(**over):
    record = {
        "schema_version": "1.6.0",
        "id": "MADEUP-2026-0001",
        "modified": "2026-12-20T10:11:12.123456789Z",
        "published": "2026-05-04T00:00:00Z",
        "aliases": ["INVENTED-7"],
        "summary": "An invented flaw",
        "affected": [_affected()],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}],
        "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-79"], "score": 7.5},
    }
    record.update(over)
    return {name: value for name, value in record.items() if value is not ...}


def _affected(name="Orrery_Core", ecosystem="PyPI", events=(("introduced", "0"), ("fixed", "1.5.0")), **over):
    ranges = [{"type": "ECOSYSTEM", "events": [{kind: text} for kind, text in events]}]
    return {"package": {"ecosystem": ecosystem, "name": name}, "ranges": ranges, **over}


def _zip(records, *, names=None, packing=zipfile.ZIP_DEFLATED):
    held = io.BytesIO()
    with zipfile.ZipFile(held, "w", packing) as archive:
        for at, record in enumerate(records):
            raw = record if isinstance(record, bytes) else json.dumps(record).encode()
            archive.writestr(zipfile.ZipInfo(names[at] if names else f"{at}.json"), raw, packing)
    held.seek(0)
    return held


def _read(records, owned=(ORRERY,), /, **limits):
    return osv.read_copy(_zip(records), owned, limits=replace(osv.LIMITS, **limits))


def _code(handle, owned=(ORRERY,), limits=osv.LIMITS, **more):
    with pytest.raises(osv.CopyRefused) as caught:
        osv.read_copy(handle, owned, limits=limits, **more)
    assert str(caught.value) == osv.REFUSALS[caught.value.code]
    return caught.value.code


# ------------------------------------------------------------------ what is kept


def test_a_record_that_names_an_owned_product_becomes_a_document_with_the_formats_fields():
    copy = _read([_record()])
    assert copy.documents == (
        {
            "schema": "mythos.advisory/v1",
            "id": "MADEUP-2026-0001",
            "aliases": ["INVENTED-7"],
            "source": "osv",
            "publisher": "MADEUP",
            "published_at": "2026-05-04T00:00:00.000000Z",
            "modified_at": "2026-12-20T10:11:12.123456Z",
            "withdrawn_at": None,
            "kind": "flaw",
            "severities": [
                {"said_by": "MADEUP", "value": "HIGH"},
                {"said_by": "MADEUP", "value": "CVSS:3.1/AV:N/AC:L"},
            ],
            "affected": [
                {
                    "product_id": "pkg:pypi/orrery-core",
                    "ranges": [{"kind": "version", "introduced": "0", "last_affected": None, "fixed": "1.5.0"}],
                    "versions": [],
                }
            ],
            "url": "https://osv.dev/vulnerability/MADEUP-2026-0001",
        },
    )
    assert (copy.records, copy.unread) == (1, ())


def test_only_the_records_that_name_an_owned_product_are_kept_and_every_one_dates_the_copy():
    other = _record(id="MADEUP-2", affected=[_affected(name="sextant")], modified="2026-12-24T00:00:00Z")
    copy = _read([_record(), other])
    assert [one["id"] for one in copy.documents] == ["MADEUP-2026-0001"]
    assert (copy.records, copy.newest_change) == (2, "2026-12-24T00:00:00.000000Z")
    raw = _zip([_record(), other])
    assert copy.size == len(raw.getvalue()) and re.fullmatch("[0-9a-f]{64}", copy.sha256)
    assert _read([other]).documents == () and _read([_record()], ()).documents == ()


def test_a_product_that_only_looks_alike_is_kept_so_that_it_can_be_said():
    npm = _record(affected=[_affected(name="Orrery", ecosystem="npm")])
    [kept] = _read([npm], ["pkg:npm/orrery"]).documents
    assert kept["affected"][0]["product_id"] == "pkg:npm/Orrery"


@pytest.mark.parametrize("ecosystem, name, product", [
    ("PyPI", "Orrery.Core", "pkg:pypi/orrery-core"),
    ("npm", "@tessel/loom", "pkg:npm/%40tessel/loom"),
    ("Go", "example.org/kelp/v2", "pkg:golang/example.org/kelp/v2"),
    ("crates.io", "orrery_core", "pkg:cargo/orrery_core"),
])
def test_each_ecosystem_s_names_come_to_the_one_spelling(ecosystem, name, product):
    [kept] = _read([_record(affected=[_affected(name=name, ecosystem=ecosystem)])], [product]).documents
    assert kept["affected"][0]["product_id"] == product


def test_an_entry_for_an_ecosystem_that_is_not_read_is_left_out_beside_one_that_is():
    [kept] = _read([_record(affected=[_affected(ecosystem="Debian:12"), _affected()])]).documents
    assert len(kept["affected"]) == 1


CANNOT_BE_READ = dict(osv.UNREADABLE_RANGE)


def _line(introduced=None, last_affected=None, fixed=None):
    return {"kind": "version", "introduced": introduced, "last_affected": last_affected, "fixed": fixed}


@pytest.mark.parametrize("events, ranges", [
    ([("introduced", "1.0"), ("fixed", "1.5")], [_line("1.0", fixed="1.5")]),
    ([("introduced", "1.0"), ("last_affected", "1.4")], [_line("1.0", "1.4")]),
    ([("introduced", "1.0")], [_line("1.0")]),
    (
        [("introduced", "0"), ("fixed", "1.5"), ("introduced", "2.0"), ("last_affected", "2.3")],
        [_line("0", fixed="1.5"), _line("2.0", "2.3")],
    ),
    ([("fixed", "1.5"), ("introduced", "0")], [CANNOT_BE_READ]),
    ([("introduced", "0"), ("introduced", "2.0")], [CANNOT_BE_READ]),
    ([("introduced", "0"), ("last_affected", "1.4"), ("fixed", "1.5")], [CANNOT_BE_READ]),
    ([("introduced", "0"), ("limit", "2.0")], [CANNOT_BE_READ]),
    ([("introduced", "0"), ("fixed", "")], [CANNOT_BE_READ]),
    ([], [CANNOT_BE_READ]),
], ids=lambda value: None)
def test_a_row_of_events_is_ranges_or_a_range_that_cannot_be_read(events, ranges):
    [kept] = _read([_record(affected=[_affected(events=events)])]).documents
    assert kept["affected"][0]["ranges"] == ranges


@pytest.mark.parametrize("ranges, versions, held", [
    ([{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "a1b2"}]}], [], [CANNOT_BE_READ]),
    ([{"type": "GIT", "events": [{"introduced": "0"}]}], ["1.0"], []),
    ([{"type": "GIT"}, {"type": "SEMVER", "events": [{"introduced": "1.0.0"}]}], [], [_line("1.0.0")]),
    ([{"type": "TIDAL", "events": [{"introduced": "1.0.0"}]}], ["1.0"], [CANNOT_BE_READ]),
], ids=["commits alone", "beside a list", "beside a range", "a kind nobody knows"])
def test_commits_alone_cannot_be_read_and_beside_versions_say_the_same_again(ranges, versions, held):
    [kept] = _read([_record(affected=[_affected(ranges=ranges, versions=versions)])]).documents
    assert kept["affected"][0]["ranges"] == held and kept["affected"][0]["versions"] == versions


@pytest.mark.parametrize("over, kind", [
    ({"id": "MAL-2026-1"}, "malicious_release"),
    ({"aliases": ["MAL-2026-1"]}, "malicious_release"),
    ({"database_specific": {"cwe_ids": ["CWE-506"]}}, "malicious_release"),
    ({"summary": "MAL- CWE-506 malicious"}, "flaw"),
    ({"database_specific": {"cwe_ids": "CWE-506"}}, "flaw"),
])
def test_a_release_an_attacker_published_is_told_by_its_id_or_its_weakness_and_never_by_prose(over, kind):
    [kept] = _read([_record(**over)]).documents
    assert kept["kind"] == kind


# ------------------------------------------------------------------ what cannot be read


@pytest.mark.parametrize("record, advisory_id, products", [
    (b"{not json", None, None),
    (b"\xff\xfe", None, None),
    (b"[]", None, None),
    (b'{"id": "A-1", "id": "A-2"}', None, None),
    (b"[" * 100_000, None, None),
    (_record(id=...), None, (ORRERY,)),
    (_record(id="see <b>here</b>"), None, (ORRERY,)),
    (_record(modified=...), "MADEUP-2026-0001", (ORRERY,)),
    (_record(withdrawn="last week"), "MADEUP-2026-0001", (ORRERY,)),
    (_record(aliases=["a b"]), "MADEUP-2026-0001", (ORRERY,)),
    (_record(aliases="INVENTED-7"), "MADEUP-2026-0001", (ORRERY,)),
    (_record(affected=[_affected(versions=["1.0", 2])]), "MADEUP-2026-0001", (ORRERY,)),
    (_record(affected=[_affected(versions=["1.0\n"])]), "MADEUP-2026-0001", (ORRERY,)),
    (_record(affected=[_affected(ranges=["x"])]), "MADEUP-2026-0001", (ORRERY,)),
    (_record(affected={"package": "x"}), "MADEUP-2026-0001", None),
    (_record(affected=[_affected(name=7)]), "MADEUP-2026-0001", None),
    (_record(affected=[_affected(name="../x")]), "MADEUP-2026-0001", None),
    (_record(affected=[_affected(name="example.org/../x", ecosystem="Go")]), "MADEUP-2026-0001", None),
], ids=lambda value: None)
def test_a_record_that_cannot_be_read_is_given_as_unread_with_what_could_be_told(record, advisory_id, products):
    copy = _read([_record(id="MADEUP-1"), record])
    assert [one["id"] for one in copy.documents] == ["MADEUP-1"]
    assert copy.unread == (osv.Unread(2, advisory_id, products),)


def test_one_that_plainly_names_nothing_owned_is_no_gap():
    copy = _read([_record(), _record(id=..., affected=[_affected(name="sextant")])])
    assert copy.unread == () and copy.records == 2
    assert _read([_record(affected=...)]).unread == ()


def test_a_withdrawal_is_kept_with_its_day():
    [kept] = _read([_record(withdrawn="2026-07-01T02:00:00+02:00")]).documents
    assert kept["withdrawn_at"] == "2026-07-01T00:00:00.000000Z"


# ------------------------------------------------------------------ the bounds


class _Watched(io.BytesIO):
    """A file that remembers the longest single read asked of it."""

    longest = 0

    def read(self, size=-1):
        self.longest = max(self.longest, len(self.getvalue()) if size is None or size < 0 else size)
        return super().read(size)


def _directory_length(raw):
    return struct.unpack("<L", raw[raw.rindex(b"PK\x05\x06") + 12 :][:4])[0]


def test_the_directory_is_refused_by_its_stated_length_before_any_of_it_is_held():
    raw = _zip([_record()] * 400, names=[f"{at:0200}" for at in range(400)]).getvalue()
    length = _directory_length(raw)
    assert length > 80_000
    at_it = replace(osv.LIMITS, directory_bytes=length)
    assert osv.read_copy(io.BytesIO(raw), [ORRERY], limits=at_it).records == 400
    under = replace(osv.LIMITS, directory_bytes=length - 1)
    assert _code(io.BytesIO(raw), limits=under) == "directory_too_large"
    # A stated length of nearly 4 GB, in a file of a few kilobytes.
    lying = bytearray(_zip([_record()]).getvalue())
    end = lying.rindex(b"PK\x05\x06")
    lying[end + 12 : end + 16] = struct.pack("<L", 0xFFFFFF00)
    watched = _Watched(bytes(lying))
    assert _code(watched) in ("directory_too_large", "not_an_archive")
    assert watched.longest <= osv.LIMITS.directory_bytes + 1


def test_the_file_is_refused_by_its_length_before_a_byte_of_it_is_read():
    raw = _zip([_record()]).getvalue()
    watched = _Watched(raw)
    assert _code(watched, limits=replace(osv.LIMITS, file_bytes=len(raw) - 1)) == "too_large"
    assert watched.longest == 0
    assert osv.read_copy(io.BytesIO(raw), [ORRERY], limits=replace(osv.LIMITS, file_bytes=len(raw))).records == 1


def test_a_record_that_unpacks_to_too_much_is_refused_without_unpacking_it():
    bomb = _zip([b" " * (64 * 1024 * 1024)])
    assert len(bomb.getvalue()) < 100_000
    limits = replace(osv.LIMITS, record_bytes=1024 * 1024)
    # As it is written, and with a stated length that hides it.
    lying = bytearray(bomb.getvalue())
    entry = lying.rindex(b"PK\x01\x02")
    lying[entry + 24 : entry + 28] = struct.pack("<L", 1000)
    for raw, codes in ((bomb.getvalue(), {"record_too_large"}), (bytes(lying), {"not_an_archive"})):
        tracemalloc.start()
        try:
            assert _code(io.BytesIO(raw), limits=limits) in codes
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 8 * 1024 * 1024, peak


@pytest.mark.parametrize("name, at_it, code", [
    ("records", 3, "too_many_records"),
    ("record_bytes", len(json.dumps(_record())), "record_too_large"),
    ("unpacked_bytes", 3 * len(json.dumps(_record())), "unpacked_too_large"),
    ("kept", 3, "too_many_kept"),
])
def test_a_copy_at_a_bound_is_read_and_one_past_it_is_refused_whole(name, at_it, code):
    records = [_record()] * 3
    assert _read(records, **{name: at_it}).records == 3
    assert _code(_zip(records), limits=replace(osv.LIMITS, **{name: at_it - 1})) == code


def test_a_few_unread_records_are_said_and_too_many_refuse_the_copy():
    records = [_record(), b"{", b"{"]
    assert len(_read(records, unread=2).unread) == 2
    assert _code(_zip(records), limits=replace(osv.LIMITS, unread=1)) == "too_many_unread"


def test_a_copy_that_takes_too_long_is_refused():
    def clock(step):
        now = [0.0]

        def tick():
            now[0] += step
            return now[0]

        return tick

    records = [_record()] * 20
    assert osv.read_copy(_zip(records), [ORRERY], clock=clock(1.0)).records == 20
    assert _code(_zip(records), clock=clock(50.0)) == "too_slow"
    assert _code(_zip([]), clock=clock(1_000.0)) == "too_slow", "the time is asked while the file is read too"


@pytest.mark.parametrize("packing", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_a_record_packed_in_a_way_with_no_bound_is_refused_unopened(packing):
    assert _code(_zip([_record()], packing=packing)) == "packed_another_way"
    assert osv.read_copy(_zip([_record()], packing=zipfile.ZIP_STORED), [ORRERY]).records == 1


def test_an_encrypted_record_is_refused_unopened():
    raw = bytearray(_zip([_record()]).getvalue())
    for mark, flags in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        raw[raw.index(mark) + flags] |= 0x1
    assert _code(io.BytesIO(bytes(raw))) == "packed_another_way"


def test_what_is_no_archive_or_holds_nothing_is_refused():
    whole = _zip([_record()]).getvalue()
    for raw in (b"", b"not a zip", whole[:-30], whole[: len(whole) // 2], whole[60:]):
        assert _code(io.BytesIO(raw)) == "not_an_archive"
    damaged = bytearray(whole)
    damaged[len(whole) // 3] ^= 0xFF
    assert _code(io.BytesIO(bytes(damaged))) == "not_an_archive"
    assert _code(_zip([])) == "no_records"


def test_a_damaged_copy_is_read_or_refused_and_raises_nothing_else():
    rng = random.Random(17)
    whole = _zip([_record(), _record(id="MADEUP-2")]).getvalue()
    ended = set()
    for _ in range(3_000):
        raw = bytearray(whole)
        for _ in range(rng.randint(1, 4)):
            raw[rng.randrange(len(raw))] = rng.randrange(256)
        if rng.random() < 0.2:
            raw = raw[: rng.randrange(len(raw))]
        try:
            osv.read_copy(io.BytesIO(bytes(raw)), [ORRERY])
            ended.add("read")
        except osv.CopyRefused as refused:
            ended.add(refused.code)
    assert {"read", "not_an_archive"} <= ended <= {"read", *osv.REFUSALS}


# ------------------------------------------------------------------ names, and what is said


def test_an_entry_s_name_is_read_by_nobody(tmp_path, monkeypatch):
    inside = tmp_path / "inside"
    inside.mkdir()
    monkeypatch.chdir(inside)
    names = ["../climbed.json", "/tmp/advisory-climbed.json", "C:\\climbed.json", "a/b/", "x" * 300, "MADEUP-9.json"]
    records = [_record(id=f"MADEUP-{at}") for at in range(len(names))]
    hostile = osv.read_copy(_zip(records, names=names), [ORRERY])
    plain = osv.read_copy(_zip(records), [ORRERY])
    assert hostile.documents == plain.documents and len(plain.documents) == len(names)
    assert [path for path in tmp_path.rglob("*")] == [inside]
    assert not Path("/tmp/advisory-climbed.json").exists()
    assert "climbed" not in repr(hostile)


def test_no_reader_here_opens_writes_or_unpacks_a_file():
    for path in (REPO / "assurance" / "advisories" / f"{name}.py" for name in ("osv", "lists", "product_ids")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        called = {
            node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        }
        assert not called & {"extract", "extractall", "write", "writestr", "mkdir", "system", "run", "eval", "exec"}
        read = {ast.unparse(node) for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        assert not any(text.endswith((".filename", ".namelist")) for text in read), path


def test_a_refusal_and_an_unread_record_say_nothing_of_what_the_file_holds():
    planted = "plantedtext"
    copy = _read([_record(id=planted + " x", summary=planted), planted.encode()])
    assert planted not in repr(copy.unread) and len(copy.unread) == 2
    for refused in osv.REFUSALS:
        said = str(osv.CopyRefused(refused))
        assert not {"\u2014", "\u2013", "!"} & set(said) and not re.search(r"\b(safe|secure|clean)\b", said)


# ------------------------------------------------------------------ what it costs

#: Four times the input may take at most this many times as long. A cost that follows the
#: length comes near 4, and one that follows its square comes near 16.
MOST_GROWTH = 8.0


def _seconds(run):
    """The processor time of one ``run``, least of three, each long enough to be measured."""
    began, times = time.process_time(), 0
    while time.process_time() - began < 0.02:
        run()
        times += 1
    least = float("inf")
    for _ in range(3):
        began = time.process_time()
        for _ in range(times):
            run()
        least = min(least, (time.process_time() - began) / times)
    return least


def _growth(of, size):
    """How many times longer four times as much takes: the middle one of three, so that a processor
    that ran at half its speed for a moment decides nothing."""
    return sorted(_seconds(of(4 * size)) / _seconds(of(size)) for _ in range(3))[1]


def _one(**over):
    raw = _zip([_record(**over)]).getvalue()
    return lambda: osv.read_copy(io.BytesIO(raw), [ORRERY])


def _many(size):
    raw = _zip([_record(id=f"MADEUP-{at}") for at in range(size)]).getvalue()
    return lambda: osv.read_copy(io.BytesIO(raw), [ORRERY])


def _events(size):
    return [step for at in range(size) for step in (("introduced", f"{at}.0"), ("fixed", f"{at}.1"))]


COSTS = {
    "records": (_many, 100),
    "events": (lambda n: _one(affected=[_affected(events=_events(n))]), 200),
    "versions": (lambda n: _one(affected=[_affected(versions=[f"1.0.{at}" for at in range(n)])]), 1_000),
    "products": (lambda n: _one(affected=[_affected()] * n), 200),
    "aliases": (lambda n: _one(aliases=[f"A-{at}" for at in range(n)]), 200),
    "nesting": (lambda n: _one(summary=json.loads("[" * 300 + "]" * 300), details=["x"] * n), 2_000),
}


@pytest.mark.parametrize("what", sorted(COSTS))
def test_a_copy_takes_no_longer_than_its_length_asks(what):
    of, size = COSTS[what]
    assert _growth(of, size) < MOST_GROWTH, what


def test_the_measure_catches_a_reader_and_a_pattern_that_grow_too_fast():
    def slow(size):
        names = [f"A-{at}" for at in range(size)]
        return lambda: [name for name in names if names.count(name) > 1]

    def pattern(size):
        return lambda text="a" * size: re.fullmatch(r"[a-z]*[a-z]*!", text)

    assert _growth(slow, 300) > MOST_GROWTH and _growth(pattern, 200) > MOST_GROWTH


def test_no_pattern_of_the_readers_takes_longer_than_its_text_is_long():
    patterns = [p for module in (osv, product_ids) for p in vars(module).values() if isinstance(p, re.Pattern)]
    assert len(patterns) >= 4
    for pattern in patterns:
        for piece in ("a", "0", "-", "_.", "2026-", "%", " "):
            def of(size, pattern=pattern, piece=piece):
                text = piece * size + "\n"
                return lambda: (pattern.fullmatch(text), pattern.sub("-", text))

            assert _growth(of, 2_000) < MOST_GROWTH, (pattern.pattern, piece)


def test_a_copy_is_read_one_record_at_a_time():
    """Two thousand records of 20 KB that name nothing owned: what is held does not add up."""
    record = _record(affected=[_affected(name="sextant")], details="x" * 20_000)
    raw = _zip([record] * 2_000).getvalue()
    handle = io.BytesIO(raw)
    tracemalloc.start()
    try:
        assert osv.read_copy(handle, [ORRERY]).records == 2_000
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 6 * 1024 * 1024 < 2_000 * 20_000, peak


# ------------------------------------------------------------------ where it stands


def test_the_readers_load_no_django_and_the_app_loads_only_the_tables():
    done = subprocess.run(
        [sys.executable, "-c", "import sys, assurance.advisories.osv\nprint('django' in sys.modules)"],
        cwd=REPO, capture_output=True, text=True, timeout=120, check=False,
    )
    assert done.returncode == 0 and done.stdout.strip() == "False", done.stderr[-500:]
    loaded = {}
    folders = ("assurance", "safety", "failsafe", "pentest", "audit", "detection", "ai_engine", "accounts", "claimsfile")
    for folder in folders:
        for path in sorted((REPO / folder).rglob("*.py")):
            if "advisories" in path.parts or "settings" in path.name or "config" in path.parts:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                named = [a.name for a in node.names] if isinstance(node, (ast.Import, ast.ImportFrom)) else []
                named.append(getattr(node, "module", "") or "")
                if any("advisories" in str(name).split(".") for name in named):
                    loaded.setdefault(path.stem, []).append(sorted(set(named)))
    # The tables, and for the records of the reading desk the bounded form alone, which loads neither.
    assert sorted(loaded.pop("models")) == [["advisories", "models"], ["assurance.advisories", "packing"]]
    assert loaded.pop("apps") == [["advisories", "signals"]]
    assert set(loaded) == {
        "fetch_advisories", "import_owned_list", "import_secrets_found", "list_due_promises", "load_advisory_copy", "read_owned_lists",
        "urls",
        # The loss figures' reading of exploited holes, whose routes are imported guarded as the
        # advisories' own are; and the reading desk's rounds, and the values taken over from its records, which
        # take the bounded form alone.
        "outside_evidence", "rounds", "outside_values",
        # Who can read a trace store, which stands beside the AI parts: loaded when that page is asked for.
        "trace_stores",
    }


@pytest.mark.parametrize("text, read", [
    ("2026-12-20T10:11:12Z", "2026-12-20T10:11:12.000000Z"),
    ("2026-12-20T10:11:12.9999999Z", "2026-12-20T10:11:12.999999Z"),
    ("2026-01-01T00:30:00+01:00", "2025-12-31T23:30:00.000000Z"),
    ("2026-02-30T00:00:00Z", None),
    ("2026-12-20", None),
    ("2026-12-20T10:11:12", None),
    ("0001-01-01T00:00:00+05:00", None),
    ("٢٠٢٦-12-20T10:11:12Z", None),
    (20261220, None),
])
def test_an_instant_has_one_spelling(text, read):
    assert product_ids.instant(text) == read
