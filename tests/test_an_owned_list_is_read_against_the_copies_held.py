"""A deployment's newest component lists are read against the advisory copies held.

Held here, over a real archive on disk and rows in the database: each component comes to the
answer the core's rule gives it, and one that cannot be told is never "nothing published";
the newest list of each place is read, and one deployment's list says nothing of another's;
the command says what it did in counts and names no component; and no transaction is open
while anything is read.

Every package, version, advisory and deployment here is invented.
"""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from django.core.management.base import CommandError
from django.db import connection
from django.test.utils import CaptureQueriesContext

from assurance.advisories import holdings, intake, osv, packing, readings
from assurance.advisories.models import AdvisoryReading, OwnedList
from assurance.models import Deployment
from tests import (
    test_a_component_list_and_an_advisory_copy_are_kept_as_they_came as kept,
)
from tests import test_no_stop_waits_on_a_claims_file as fence
from tests.test_a_component_list_and_an_advisory_copy_are_kept_as_they_came import (
    NOW,
    OLD,
    _keep,
    _list,
    _run,
)
from tests.test_an_advisory_copy_is_read_within_its_bounds_or_refused import (
    _affected,
    _record,
    _zip,
)

pytestmark = pytest.mark.django_db
#: The fixtures of the file that holds the lists and the copies.
deployment, folder = kept.deployment, kept.folder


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


def test_what_is_more_than_one_row_holds_is_said_and_the_other_lists_are_read(folder, deployment, monkeypatch):
    _keep([OLD])
    held = _list(deployment, [("orrery_core", "1.4.2")])
    small = _list(deployment, [("kelp", "1.0")], place="gateway image")
    most = max(len(packing.pack(row.content())) for row in _read()) - 1
    monkeypatch.setattr(packing, "MAX_PACKED", most)
    with pytest.raises(CommandError, match=f"1 list.*no new reading.*{held.uuid}"):
        _run("read_owned_lists")
    assert [row.owned_list_id for row in AdvisoryReading.objects.all()] == [small.id, small.id, held.id]


def test_the_command_records_a_reading_and_names_no_component(folder, deployment, monkeypatch):
    _keep([OLD])
    _list(deployment, [("orrery_core", "1.4.2"), ("kelp", "1.0")])
    monkeypatch.setattr("django.utils.timezone.now", lambda: NOW)
    said = _run("read_owned_lists")
    assert "affected 1, nothing_published 1" in said and "1 list(s) read" in said
    assert "orrery" not in said and "kelp" not in said
    monkeypatch.delenv(holdings.DIRECTORY_VARIABLE)
    with pytest.raises(CommandError, match="nothing was read"):
        _run("read_owned_lists")


def test_nothing_a_list_carried_beyond_names_and_versions_is_in_a_reading(folder, deployment):
    planted = ("PLANTED-LOGIN", "PLANTED-HOST", "PLANTED-PATH")
    tree = {"name": "own", "dependencies": {
        "orrery": {"version": "1.0.0", "resolved": f"https://u:{planted[0]}@registry.npmjs.org/orrery/-/orrery-1.0.0.tgz"},
        "sextant": {"version": "2.0.0", "resolved": "git+ssh://git@PLANTED-HOST/o.git#a1"},
        "kelp": {"version": "1.0.0", "resolved": "file:/home/PLANTED-PATH/kelp"},
    }}
    _keep([_record(affected=[_affected(name="orrery", ecosystem="npm")])], "npm")
    intake.record(json.dumps(tree).encode(), "npm", deployment=deployment, place="agent host", by_ref="user:1")
    [row] = _read()
    columns = {f.attname: getattr(row, f.attname) for f in row._meta.concrete_fields}
    opened = json.dumps([row.content(), columns], default=str)
    assert "product_unconfirmed" in opened and [word for word in planted if word in opened] == []


# ------------------------------------------------------------------ no stop waits on it


@pytest.mark.django_db(transaction=True)
def test_a_reading_is_worked_out_with_no_transaction_open_and_is_one_insert(folder, deployment, monkeypatch):
    _keep([OLD])
    _list(deployment, [("orrery_core", "1.4.2")])
    looked = []
    for module, name in ((osv, "read_copy"), (readings.core, "read_component"), (packing, "spelled")):
        def call(*args, real=getattr(module, name), name=name, **kwargs):
            looked.append((name, connection.in_atomic_block))
            return real(*args, **kwargs)

        monkeypatch.setattr(module, name, call)
    with CaptureQueriesContext(connection) as queries:
        _read()
    assert {name for name, _ in looked} == {"read_copy", "read_component", "spelled"}
    assert not [name for name, inside in looked if inside]
    writes = [q["sql"].split('"')[1] for q in queries if q["sql"].startswith(("INSERT", "UPDATE", "DELETE"))]
    assert writes == [AdvisoryReading._meta.db_table]


def test_nothing_a_stop_runs_through_imports_the_reading_or_the_rule(monkeypatch):
    monkeypatch.setattr(fence, "FENCED", ("assurance.advisories.readings", "mythos_core.advisories"))
    sources = fence._sources()
    roots = fence._stop_modules(sources)
    assert fence._fenced_paths(sources, roots) == []
    package, source = sources["assurance.models"]
    planted = {**sources, "assurance.models": (package, source + "\nfrom .advisories import readings\n")}
    assert fence._fenced_paths(planted, roots), "the fence itself catches one"
    assert "readings" not in kept.READERS, "the tables' own fence is over the readers alone"
