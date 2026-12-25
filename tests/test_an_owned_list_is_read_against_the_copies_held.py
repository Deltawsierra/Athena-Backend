"""A deployment's newest component lists are read against the advisory copies held.

Held here, over a real archive on disk and rows in the database:

- each component comes to the answer the core's rule gives it, and one that cannot be told
  is never "nothing published";
- the copy in force is the one with the newest news: a refused, an older or a much shorter
  file takes nothing away, and a half-written one is never read;
- the newest list of each place is read, one deployment's list says nothing of another's, and
  what was recorded is never rewritten;
- each command signs its person in, says what it did in counts, and records nothing when it
  refuses;
- no stop waits on any of it: every check comes before the one insert, nothing a stop runs
  through loads the readers, and removing an operator writes no row here.

Every package, version, advisory and deployment here is invented.
"""

from __future__ import annotations

import getpass
import io
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError, OperationalError, connection, transaction
from django.db.migrations.exceptions import IrreversibleError
from django.db.migrations.loader import MigrationLoader
from django.test.utils import CaptureQueriesContext

from assurance.advisories import (
    holdings,
    intake,
    lists,
    osv,
    packing,
    readings,
    signals,
)
from assurance.advisories.models import (
    AdvisoryCopy,
    AdvisoryReading,
    AdvisoryRecordRewriteRefused,
    OwnedList,
)
from assurance.models import AssuranceClaim, Deployment
from tests import test_no_stop_waits_on_a_claims_file as fence
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import (
    _claim,
    _ready_with_footings,
    _take_down,
)
from tests.test_a_hung_recompute_never_holds_a_take_down import LANDS_WITHIN, _warm
from tests.test_a_reverse_past_the_carry_is_refused import _copy_of_this_database
from tests.test_a_reverse_that_would_drop_a_recorded_claims_file_is_refused import (
    _migrate,
)
from tests.test_an_advisory_copy_is_read_within_its_bounds_or_refused import (
    _affected,
    _record,
    _zip,
)
from tests.test_no_control_holds_back_a_stop import STOP_LATENCY_BOUND

REPO = Path(__file__).resolve().parent.parent
User = get_user_model()
NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)
TYPED = "typed-at-the-prompt"

pytestmark = pytest.mark.django_db


@pytest.fixture
def folder(tmp_path, monkeypatch):
    made = tmp_path / "copies"
    made.mkdir()
    monkeypatch.setenv(holdings.DIRECTORY_VARIABLE, str(made))
    return made


@pytest.fixture
def deployment():
    return Deployment.objects.create(name="lighthouse", owner=User.objects.create_user("ada", role="admin"))


def _keep(records, ecosystem="PyPI", *, fetched_at=NOW, **more):
    return holdings.keep(_zip(records), ecosystem, fetched_at=fetched_at, brought_by="person", by_ref="user:1", **more)


def _list(deployment, packages, place="agent host", form="pip", **more):
    raw = json.dumps([{"name": name, "version": version} for name, version in packages]).encode()
    return intake.record(raw, form, deployment=deployment, place=place, by_ref="user:1", **more)


def _read(as_of=NOW):
    return [row for _held, row in readings.read_lists(as_of=as_of)]


def _answers(row):
    """The answer and reason of each component, by its name."""
    said, content, components = {}, row.content(), row.owned_list.components()
    for one in content["named"]:
        said[components[one["at"]]["name"]] = (one["answer"], one["reason"])
    for group in content["rest"]:
        for at in group["at"]:
            said[components[at]["name"]] = (group["answer"], group["reason"])
    assert len(said) == len(components) == row.owned_list.total
    return said


OLD = _record(id="MADEUP-1", aliases=[], modified="2026-12-24T00:00:00Z")
OTHER = _record(
    id="MADEUP-2", aliases=[], affected=[_affected(name="sextant", events=[("introduced", "2.0.0b1"), ("fixed", "2.4")])]
)


# ------------------------------------------------------------------ what a reading says


def test_each_component_comes_to_the_answer_the_rule_gives_it(folder, deployment):
    copy = _keep([OLD, OTHER])
    held = _list(deployment, [("orrery_core", "1.4.2"), ("sextant", "2.4"), ("kelp", "1.0"), ("Sextant", "2.0.0b3")])
    [row] = _read()
    assert _answers(row) == {
        "orrery_core": ("affected", "in_range"),
        "sextant": ("not_affected", "past_the_fix"),
        "Sextant": ("affected", "in_range"),
        "kelp": ("nothing_published", "none_names_it"),
    }
    content = row.content()
    assert [one["at"] for one in content["named"]] == [0, 3, 1], "the worst first, then the list's order"
    assert row.counts == {**dict.fromkeys(row.counts, 0), "affected": 2, "not_affected": 1, "nothing_published": 1}
    assert sum(row.counts.values()) == held.total and row.owned_list_id == held.id
    assert content["advisories"]["MADEUP-1"]["url"] == "https://osv.dev/vulnerability/MADEUP-1"
    assert content["named"][0]["answers"][0]["fixed_in"] == ["1.5.0"]
    [said] = row.copies
    assert said["copy"] == str(copy.uuid) and said["sha256"] == copy.sha256 and said["standing"] == "fresh"
    assert row.rule == readings.rule_digest() and row.digest == packing.digest_of(content)


def test_an_old_copy_still_accuses_and_no_longer_acquits(folder, deployment):
    _keep([OLD, OTHER])
    _list(deployment, [("orrery_core", "1.4.2"), ("sextant", "2.4"), ("kelp", "1.0")])
    [row] = _read(NOW + timedelta(days=30))
    assert _answers(row) == {
        "orrery_core": ("affected", "in_range"),
        "sextant": ("not_looked", "copy_old"),
        "kelp": ("not_looked", "copy_old"),
    }


def test_what_no_copy_covers_was_not_looked_at(folder, deployment):
    _list(deployment, [("orrery_core", "1.4.2")])
    dpkg = b"libtide6\t1.0-1\ttide\t1.0-1\tii \n"
    intake.record(dpkg, "dpkg", deployment=deployment, place="base image", by_ref="user:1", distribution="debian")
    first, second = _read()
    assert _answers(first) == {"orrery_core": ("not_looked", "no_copy")}
    assert _answers(second) == {"tide": ("not_looked", "not_covered")}


@pytest.mark.parametrize("harm", ["gone", "changed", "cut"])
def test_a_copy_whose_file_is_not_the_one_on_record_is_not_held(folder, deployment, harm):
    copy = _keep([OLD])
    _list(deployment, [("orrery_core", "1.4.2"), ("kelp", "1.0")])
    path = holdings.path_of(copy)
    if harm == "gone":
        path.unlink()
    elif harm == "changed":
        path.write_bytes(_zip([OTHER]).getvalue())
    else:
        path.write_bytes(path.read_bytes()[:50])
    [row] = _read()
    assert set(_answers(row).values()) == {("not_looked", "no_copy")}
    assert row.copies[0]["standing"] == "no_copy"


def test_a_record_that_could_not_be_read_is_never_nothing_published(folder, deployment):
    unreadable = _record(id="MADEUP-3", affected=[_affected(name="kelp")], withdrawn="last week")
    anything = b"{"
    _keep([OLD, unreadable, anything])
    _list(deployment, [("orrery_core", "1.4.2"), ("kelp", "1.0"), ("loom", "1.0")])
    [row] = _read()
    assert _answers(row) == {
        "orrery_core": ("affected", "in_range"),
        "kelp": ("range_not_readable", "range_unreadable"),
        "loom": ("nothing_published", "none_names_it"),
    }
    assert row.copies[0]["may_name_anything"] == 1, "it could be about any of them, and the reading says so"


def test_a_record_that_names_more_than_the_rule_takes_does_not_end_the_reading(folder, deployment, monkeypatch):
    """The rule takes so many products in one advisory, and a record that names more, or one
    the rule refuses, is still said beside each of the products it names."""
    names = ["orrery_core", "kelp", "sextant"]
    _keep([_record(id="MADEUP-4", affected=[_affected(name=name) for name in names], withdrawn="last week")])
    _list(deployment, [(name, "1.0") for name in [*names, "loom"]])
    monkeypatch.setattr(readings.core, "MAX_AFFECTED", 2)
    [row] = _read()
    said = _answers(row)
    assert {said[name] for name in names} == {("range_not_readable", "range_unreadable")}
    assert said["loom"] == ("nothing_published", "none_names_it")
    assert row.content()["advisories"]["MADEUP-4"] == {"read": False}, "nothing is told of what was not read"


def test_a_version_no_order_can_place_is_said_and_ends_nothing(folder, deployment):
    _keep([OLD, OTHER])
    _list(deployment, [("orrery_core", "as built"), ("sextant", "2.4")])
    [row] = _read()
    assert _answers(row)["orrery_core"][0] == "version_not_comparable"
    assert _answers(row)["sextant"] == ("not_affected", "past_the_fix")


def test_a_package_that_may_not_be_the_public_one_is_a_question(folder, deployment):
    _keep([OLD])
    raw = json.dumps([{"name": "orrery_core", "version": "1.4.2", "editable_project_location": "/srv/o"}]).encode()
    intake.record(raw, "pip", deployment=deployment, place="agent host", by_ref="user:1")
    [row] = _read()
    assert _answers(row) == {"orrery_core": ("product_not_matched", "product_unconfirmed")}


def test_the_newest_list_of_each_place_is_read_and_each_deployment_s_alone(folder, deployment):
    _keep([OLD])
    first = _list(deployment, [("orrery_core", "1.4.2")])
    newer = _list(deployment, [("orrery_core", "1.5.0")])
    gateway = _list(deployment, [("orrery_core", "1.3.0")], place="gateway image")
    another = Deployment.objects.create(name="harbour", owner=deployment.owner)
    theirs = _list(another, [("kelp", "1.0")])
    rows = _read()
    assert [row.owned_list_id for row in rows] == [newer.id, gateway.id, theirs.id]
    assert [_answers(row).popitem()[1][0] for row in rows] == ["not_affected", "affected", "nothing_published"]
    assert OwnedList.objects.filter(id=first.id).exists(), "the list before it stays on record"
    _read()
    assert AdvisoryReading.objects.count() == 6, "and so does every reading"


# ------------------------------------------------------------------ the copies


def test_the_copy_in_force_is_the_one_with_the_newest_news(folder):
    newest = _keep([OLD])
    older = _keep([_record(modified="2026-11-01T00:00:00Z")])
    assert older.state == "whole" and holdings.in_force("PyPI") == newest
    assert holdings.in_force("npm") is None, "and each ecosystem has its own"
    later = _keep([_record(modified="2026-12-25T00:00:00Z")])
    assert holdings.in_force("PyPI") == later


@pytest.mark.parametrize("raw, why", [
    (b"not a zip", "not_an_archive"),
    (_zip([b"{"]).getvalue(), "undated"),
    (_zip([]).getvalue(), "no_records"),
])
def test_a_refused_copy_is_recorded_with_why_and_takes_nothing_away(folder, raw, why):
    held = _keep([OLD])
    before = sorted(path.name for path in folder.iterdir())
    refused = holdings.keep(io.BytesIO(raw), "PyPI", fetched_at=NOW, brought_by="fetch")
    assert (refused.state, refused.why) == ("refused", why) and why in holdings.REFUSALS
    assert holdings.in_force("PyPI") == held
    assert sorted(path.name for path in folder.iterdir()) == before


def test_a_copy_with_a_record_from_the_future_never_comes_into_force(folder):
    """In force, it would keep every later copy out until that day came."""
    held = _keep([OLD])
    ahead = (datetime.now(UTC) + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    refused = _keep([OLD, _record(id="MADEUP-5", modified=ahead)])
    assert (refused.state, refused.why) == ("refused", "dated_ahead") and holdings.in_force("PyPI") == held
    # A clock that is a little slow is no reason to refuse one.
    soon = (datetime.now(UTC) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert _keep([_record(modified=soon)]).state == "whole"


def test_a_clean_up_that_fails_does_not_unsay_what_was_recorded(folder, monkeypatch, caplog):
    for fault in (OSError("gone"), OperationalError("locked")):
        def failing(*args, fault=fault, **kwargs):
            raise fault

        monkeypatch.setattr(holdings, "forget", failing)
        row = _keep([OLD])
        assert row.state == "whole" and AdvisoryCopy.objects.filter(id=row.id).exists()
    assert caplog.text.count("could not be removed") == 2


def test_a_copy_with_far_fewer_records_waits_for_a_person(folder):
    held = _keep([_record(id=f"MADEUP-{at}") for at in range(10)])
    shorter = [_record(id=f"MADEUP-{at}", modified="2026-12-25T00:00:00Z") for at in range(8)]
    assert _keep(shorter).why == "fewer_records" and holdings.in_force("PyPI") == held
    assert _keep(shorter, accept_fewer=True) == holdings.in_force("PyPI") != held
    nine_tenths = [_record(id=f"MADEUP-{at}", modified="2026-12-25T01:00:00Z") for at in range(9)]
    assert _keep(nine_tenths).state == "whole"


def test_a_file_past_its_bound_is_not_written_to_its_end(folder):
    raw = _zip([OLD]).getvalue()

    class Endless(io.RawIOBase):
        given = 0

        def read(self, size=-1):
            assert 0 < size <= 1024 * 1024
            self.given += size
            return b"\0" * size

    source, limits = Endless(), osv.Limits(file_bytes=3 * 1024 * 1024)
    refused = holdings.keep(source, "PyPI", fetched_at=NOW, brought_by="fetch", limits=limits)
    assert refused.why == "too_large" and source.given == limits.file_bytes + 1
    assert list(folder.iterdir()) == []
    at_it = osv.Limits(file_bytes=len(raw))
    assert holdings.keep(io.BytesIO(raw), "PyPI", fetched_at=NOW, brought_by="fetch", limits=at_it).state == "whole"


def test_a_load_that_is_ended_part_way_leaves_what_was_in_force(folder, monkeypatch):
    held = _keep([OLD])
    names = {path.name for path in folder.iterdir()}
    for module, name in ((holdings.osv, "read_copy"), (holdings.os, "replace")):
        def ended(*args, **kwargs):
            raise KeyboardInterrupt

        with monkeypatch.context() as patched:
            patched.setattr(module, name, ended)
            with pytest.raises(KeyboardInterrupt):
                _keep([_record(modified="2026-12-25T00:00:00Z")])
        assert holdings.in_force("PyPI") == held and AdvisoryCopy.objects.count() == 1
        assert {path.name for path in folder.iterdir()} == names


def test_two_copies_are_kept_and_nothing_that_is_not_ours_is_touched(folder):
    rows = [_keep([_record(modified=f"2026-12-2{at}T00:00:00Z")]) for at in range(1, 5)]
    strangers = {"notes.txt": b"x", "a.zip": b"x", "f" * 64 + ".zip.bak": b"x"}
    for name, raw in {**strangers, "incoming-left.part": b"x"}.items():
        (folder / name).write_bytes(raw)
    assert len(list(folder.glob("*.zip"))) == 5, "each is a day old before it goes"
    long_ago = time.time() - 2 * holdings.FORGOTTEN_AFTER
    for path in folder.iterdir():
        os.utime(path, (long_ago, long_ago))
    assert holdings.forget(folder) == 3
    kept = {f"{row.sha256}.zip" for row in rows[-2:]}
    assert {path.name for path in folder.iterdir()} == kept | set(strangers)


def test_a_file_s_place_comes_from_a_digest_and_nothing_else(folder):
    for sha256 in ("", "../../etc/x", "a" * 63, "A" * 64):
        with pytest.raises(ValueError, match="no digest"):
            holdings.path_of(AdvisoryCopy(sha256=sha256))
    with pytest.raises(ValueError, match="not read"):
        _keep([OLD], "../npm")


def test_without_a_directory_nothing_is_kept_and_nothing_recorded(tmp_path, monkeypatch):
    for named in (None, "", str(tmp_path / "absent")):
        if named is None:
            monkeypatch.delenv(holdings.DIRECTORY_VARIABLE, raising=False)
        else:
            monkeypatch.setenv(holdings.DIRECTORY_VARIABLE, named)
        with pytest.raises(holdings.NoDirectory):
            _keep([OLD])
        with pytest.raises(CommandError, match="nothing was read"):
            call_command("read_owned_lists")
    assert not AdvisoryCopy.objects.exists()


# ------------------------------------------------------------------ the rows


def test_no_recorded_row_is_rewritten_or_deleted_by_hand(folder, deployment):
    copy, held = _keep([OLD]), _list(deployment, [("kelp", "1.0")])
    [row] = _read()
    for one in (copy, held, row):
        with pytest.raises(AdvisoryRecordRewriteRefused):
            one.save()
        with pytest.raises(AdvisoryRecordRewriteRefused):
            one.delete()
        with pytest.raises(AdvisoryRecordRewriteRefused):
            type(one).objects.all().delete()
        with pytest.raises(AdvisoryRecordRewriteRefused):
            type(one).objects.update(recorded_at=NOW)
    deployment.delete()
    assert not OwnedList.objects.exists() and not AdvisoryReading.objects.exists()
    assert AdvisoryCopy.objects.exists(), "a copy is the installation's"


@pytest.mark.parametrize("columns", [
    {"state": "whole", "why": "too_large"},
    {"state": "whole", "newest_change": None},
    {"state": "whole", "sha256": ""},
    {"state": "refused", "why": ""},
])
def test_the_database_holds_a_copy_to_being_whole_or_saying_why(columns):
    whole = {"state": "whole", "why": "", "sha256": "a" * 64, "size": 1, "records": 1, "newest_change": NOW}
    base = {"source": "osv", "ecosystem": "PyPI", "fetched_at": NOW, "brought_by": "fetch"}
    AdvisoryCopy.objects.create(**base, **whole)
    with pytest.raises(IntegrityError), transaction.atomic():
        AdvisoryCopy.objects.create(**base, **{**whole, **columns})


def test_removing_an_operator_writes_no_row_here(deployment):
    person = User.objects.create_user("bea", role="admin")
    raw = json.dumps([{"name": "kelp", "version": "1.0"}]).encode()
    held = intake.record(raw, "pip", deployment=deployment, place="agent host", by_ref=f"user:{person.pk}")
    with CaptureQueriesContext(connection) as queries:
        person.delete()
    tables = {model._meta.db_table for model in (OwnedList, AdvisoryCopy, AdvisoryReading)}
    assert not [q["sql"] for q in queries if any(table in q["sql"] for table in tables)]
    assert OwnedList.objects.get(id=held.id).recorded_by_ref == held.recorded_by_ref


def test_a_place_is_one_printable_line_and_a_refused_list_records_nothing(deployment):
    for place in ("", "  ", "x" * 81, "a\nb"):
        with pytest.raises(intake.PlaceRefused):
            _list(deployment, [("kelp", "1.0")], place=place)
    with pytest.raises(lists.ListRefused):
        _list(deployment, [])
    with pytest.raises(ValueError, match="whole is"):
        _list(deployment, [("kelp", "1.0")], whole="all")
    assert not OwnedList.objects.exists()


def test_what_is_more_than_one_row_holds_is_refused_and_said(folder, deployment, typed, tmp_path, monkeypatch):
    _keep([OLD])
    held = _list(deployment, [("orrery_core", "1.4.2")])
    small = _list(deployment, [("kelp", "1.0")], place="gateway image")
    most = max(len(packing.pack(row.content())) for row in _read()) - 1
    monkeypatch.setattr(packing, "MAX_PACKED", most)
    with pytest.raises(CommandError, match=f"1 list.*no new reading.*{held.uuid}"):
        _run("read_owned_lists")
    assert [row.owned_list_id for row in AdvisoryReading.objects.all()] == [small.id, small.id, held.id]
    monkeypatch.setattr(packing, "MAX_PACKED", 10)
    options = ["--format", "pip", "--deployment", str(deployment.uuid), "--place", "agent host", "--as", "cid"]
    with pytest.raises(CommandError, match="more than one record holds"):
        _run("import_owned_list", _written(tmp_path, PIP), *options)
    assert OwnedList.objects.count() == 2


def test_no_login_address_or_path_of_a_list_is_in_a_row_once_it_is_opened(folder, deployment):
    """The search for planted secrets reads every row as text, and a packed column is not
    text: so the rows of a list that carries some are opened here."""
    planted = ("PLANTED-LOGIN", "PLANTED-HOST", "PLANTED-PATH", "PLANTED-NOTE")
    tree = {"name": "own", "path": "/srv/PLANTED-PATH", "dependencies": {
        "orrery": {"version": "1.0.0", "resolved": "https://u:PLANTED-LOGIN@registry.npmjs.org/orrery/-/orrery-1.0.0.tgz"},
        "sextant": {"version": "2.0.0", "resolved": "git+ssh://git@PLANTED-HOST/o.git#a1", "note": "PLANTED-NOTE"},
        "kelp": {"version": "1.0.0", "resolved": "file:/home/PLANTED-PATH/kelp", "path": "/srv/PLANTED-PATH"},
    }}
    _keep([_record(affected=[_affected(name="orrery", ecosystem="npm")])], "npm")
    held = intake.record(json.dumps(tree).encode(), "npm", deployment=deployment, place="agent host", by_ref="user:1")
    [row] = _read()
    columns = [{f.attname: getattr(one, f.attname) for f in one._meta.concrete_fields} for one in (held, row)]
    opened = json.dumps([held.components(), row.content(), columns], default=str)
    assert held.total == 3 and "sextant" in opened
    assert [word for word in planted if word in opened] == []


def test_a_packed_row_reads_back_as_it_was_and_never_past_its_bound(monkeypatch):
    value = {"b": [1, None, "tidé"], "a": {}}
    assert packing.unpack(packing.pack(value)) == value == packing.unpack(memoryview(packing.pack(value)))
    assert packing.digest_of({"a": 1, "b": 2}) == packing.digest_of({"b": 2, "a": 1}) != packing.digest_of({"a": 1})
    whole = packing.pack("x" * 1_000)
    with pytest.raises(packing.TooLarge):
        packing.unpack(whole[:-5])
    monkeypatch.setattr(packing, "MAX_UNPACKED", 1_001)
    for wrong in (lambda: packing.unpack(whole), lambda: packing.pack("x" * 1_000)):
        with pytest.raises(packing.TooLarge):
            wrong()


# ------------------------------------------------------------------ a reverse


@pytest.mark.django_db(transaction=True)
def test_a_reverse_that_would_drop_a_recorded_row_is_refused_with_nothing_unapplied(tmp_path, folder, deployment):
    loader = MigrationLoader(None, ignore_no_migrations=True)
    [made] = [
        migration for (app, _), migration in loader.disk_migrations.items() if app == "assurance"
        and {getattr(o, "name", "") for o in migration.operations if type(o).__name__ == "CreateModel"} & set(signals.TABLES)
    ]
    [(_, before)] = [key for key in made.dependencies if key[0] == "assurance"]
    created = {o.name for o in made.operations if type(o).__name__ == "CreateModel"}
    assert created == set(signals.TABLES)

    def tables(database):
        db = sqlite3.connect(database)
        try:
            return {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")} & {
                model._meta.db_table for model in (OwnedList, AdvisoryCopy, AdvisoryReading)}
        finally:
            db.close()

    empty = _copy_of_this_database(tmp_path)
    allowed = _migrate(empty, "assurance", before)
    assert allowed.returncode == 0 and tables(empty) == set(), allowed.stderr[-500:]
    empty.unlink()
    _keep([OLD])
    copy = _copy_of_this_database(tmp_path)
    refused = _migrate(copy, "assurance", before)
    assert refused.returncode != 0 and "IrreversibleError" in refused.stderr and len(tables(copy)) == 3
    receiver = signals.refuse_a_reverse_that_drops_an_advisory_record
    with pytest.raises(IrreversibleError, match="1 recorded row that"):
        receiver(apps.get_app_config("assurance"), plan=[(made, True)], using="default")
    receiver(apps.get_app_config("assurance"), plan=[(made, False)], using="default")
    receiver(apps.get_app_config("auth"), plan=[(made, True)], using="default")


# ------------------------------------------------------------------ the commands


class _Terminal(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def typed(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Terminal())
    monkeypatch.setattr(getpass, "getpass", lambda prompt: TYPED)
    for name, role in (("cid", "admin"), ("dov", "analyst")):
        User.objects.create_user(name, password=TYPED, role=role)


def _run(command, *arguments):
    out = io.StringIO()
    call_command(command, *arguments, stdout=out)
    return out.getvalue()


def _written(tmp_path, raw):
    path = tmp_path / "given"
    path.write_bytes(raw)
    return str(path)


PIP = json.dumps([{"name": "orrery_core", "version": "1.4.2"}, {"name": "own", "version": "1",
                                                                "editable_project_location": "/srv"}]).encode()


def test_the_three_commands_take_a_list_and_a_copy_to_a_reading(folder, deployment, typed, tmp_path):
    options = ["--format", "pip", "--deployment", str(deployment.uuid), "--place", "agent host", "--as", "cid"]
    said = _run("import_owned_list", _written(tmp_path, PIP), *options, "--whole", "yes")
    assert "2 component(s), 0 row(s) that could not be read" in said and "1 of them are not known" in said
    held = OwnedList.objects.get()
    assert (held.whole, held.source, held.recorded_by_ref) == (
        "yes", "package_list", f"user:{User.objects.get(username='cid').pk}")
    recent = _record(modified=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))
    copy = _written(tmp_path, _zip([recent]).getvalue())
    assert "1 record(s)" in _run("load_advisory_copy", copy, "--ecosystem", "PyPI", "--as", "cid")
    said = _run("read_owned_lists")
    assert "affected 1, product_not_matched 1" in said and "1 list(s) read" in said
    assert "orrery" not in said, "a command's output names no component"


def test_the_formats_are_printed_with_the_command_a_customer_runs():
    said = _run("import_owned_list", "--formats")
    assert [line.partition(":")[0] for line in said.splitlines()] == list(lists.FORMATS)
    assert lists.DPKG_COMMAND in said and lists.RPM_COMMAND in said


@pytest.mark.parametrize("over, says", [
    ({"--as": "dov"}, "only an admin"),
    ({"--as": "nobody"}, "do not authenticate"),
    ({"--as": ""}, "are needed"),
    ({"--deployment": "7"}, "not a uuid"),
    ({"--deployment": "00000000-0000-4000-8000-000000000000"}, "no such deployment"),
    ({"--place": "a\nb"}, "one printable line"),
    ({"--format": "npm"}, "not_readable"),
    ({"path": "/absent"}, "could not be read"),
])
def test_a_list_that_is_refused_is_said_with_why_and_not_recorded(deployment, typed, tmp_path, over, says):
    options = {"--format": "pip", "--deployment": str(deployment.uuid), "--place": "agent host", "--as": "cid", **over}
    path = options.pop("path", None) or _written(tmp_path, PIP)
    with pytest.raises(CommandError, match=says) as caught:
        _run("import_owned_list", path, *[part for pair in options.items() for part in pair])
    assert "orrery" not in str(caught.value) and not OwnedList.objects.exists()


@pytest.mark.parametrize("more, says, recorded", [
    (["--as", "dov"], "only an admin", 0),
    (["--as", "cid", "--fetched-at", "2199-01-01"], "is after now", 0),
    (["--as", "cid", "--fetched-at", "soon"], "not a day", 0),
    (["--as", "cid"], "not_an_archive", 1),
])
def test_a_copy_that_is_refused_is_said_with_why(folder, typed, tmp_path, more, says, recorded):
    with pytest.raises(CommandError, match=says):
        _run("load_advisory_copy", _written(tmp_path, b"no zip"), "--ecosystem", "PyPI", *more)
    assert AdvisoryCopy.objects.count() == recorded and list(folder.iterdir()) == []


# ------------------------------------------------------------------ no stop waits on it


@pytest.mark.django_db(transaction=True)
def test_every_check_is_made_with_no_transaction_open_and_each_row_is_one_insert(folder, deployment, monkeypatch):
    looked = []

    def watched(module, name):
        real = getattr(module, name)

        def call(*args, **kwargs):
            looked.append((name, connection.in_atomic_block))
            return real(*args, **kwargs)

        monkeypatch.setattr(module, name, call)

    watched(lists, "read_list")
    watched(osv, "read_copy")
    watched(readings.core, "read_component")
    watched(packing, "spelled")
    with CaptureQueriesContext(connection) as queries:
        _keep([OLD])
        _list(deployment, [("orrery_core", "1.4.2")])
        _read()
    assert {name for name, _ in looked} == {"read_list", "read_copy", "read_component", "spelled"}
    assert not [name for name, inside in looked if inside]
    writes = [q["sql"].split('"')[1] for q in queries if q["sql"].startswith(("INSERT", "UPDATE", "DELETE"))]
    assert writes == [model._meta.db_table for model in (AdvisoryCopy, OwnedList, AdvisoryReading)]


@pytest.mark.django_db(transaction=True)
def test_a_stop_lands_within_its_bound_while_the_largest_lists_are_written_back_to_back():
    dep, first = _ready_with_footings()
    claims = [first, *(_claim(dep, 10 + n) for n in range(5))]
    _warm(dep, first)
    packed = os.urandom(packing.MAX_PACKED)
    done, wrote_one, wrote = threading.Event(), threading.Event(), {"rows": 0, "held": 0.0}

    def write():
        try:
            while not done.is_set() and wrote["rows"] < 100:
                row = OwnedList(deployment=dep, place="agent host", source="package_list", format="npm",
                                packed=packed, digest="sha256:x", total=1, recorded_by_ref="user:1")
                began = time.monotonic()
                with transaction.atomic():
                    row.save()
                wrote["held"] = max(wrote["held"], time.monotonic() - began)
                wrote["rows"] += 1
                wrote_one.set()
        except Exception as exc:  # noqa: BLE001 - reported by the assertions below
            wrote["error"] = exc
        finally:
            wrote_one.set()
            connection.close()

    writer = threading.Thread(target=write, daemon=True)
    writer.start()
    timings = []
    try:
        assert wrote_one.wait(LANDS_WITHIN), "no list was ever recorded"
        for claim in claims:
            began = time.monotonic()
            answer, _sqls = _take_down(dep, claim, AssuranceClaim.ClaimStatus.REVOKED)
            timings.append((round(time.monotonic() - began, 3), answer.status_code, writer.is_alive()))
    finally:
        done.set()
        writer.join(LANDS_WITHIN)
    print(f"{len(packed)} bytes a row, {wrote['rows']} rows, longest insert {wrote['held']:.3f} s, take-downs {timings}")
    assert "error" not in wrote and wrote["rows"] >= 2, wrote
    assert [took for took, *_ in timings if took > STOP_LATENCY_BOUND] == [], (timings, wrote)
    assert [(status, during) for _, status, during in timings] == [(200, True)] * len(claims), timings


READERS = ("intake", "holdings", "readings", "lists", "osv")


def test_nothing_a_stop_runs_through_imports_the_readers_or_the_rule(monkeypatch):
    fenced = tuple(f"assurance.advisories.{name}" for name in READERS)
    monkeypatch.setattr(fence, "FENCED", (*fenced, "mythos_core.advisories"))
    sources = fence._sources()
    roots = fence._stop_modules(sources)
    assert fence._fenced_paths(sources, roots) == []
    package, source = sources["assurance.models"]
    planted = {**sources, "assurance.models": (package, source + "\nfrom .advisories import readings\n")}
    assert fence._fenced_paths(planted, roots), "the fence itself catches one"


def test_a_served_process_loads_the_tables_and_none_of_the_readers():
    code = (
        "import django, sys\ndjango.setup()\nfrom django.urls import get_resolver\nget_resolver().url_patterns\n"
        "print(sorted(m for m in sys.modules if 'advisories' in m))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], cwd=REPO, capture_output=True, text=True, timeout=300, check=False,
        env={**os.environ, "DJANGO_SETTINGS_MODULE": "tests.settings_test"},
    )
    assert done.returncode == 0, done.stderr[-1000:]
    assert done.stdout.strip().splitlines()[-1] == str(
        ["assurance.advisories", "assurance.advisories.models", "assurance.advisories.packing",
         "assurance.advisories.signals"])
