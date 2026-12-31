"""What goes wrong when a year turns, kept out for every year.

A clock read without its zone gives the machine's local time: around midnight on 31 December that is another day
and another year than the UTC every record here is written in. A week's own year (``%G``) differs from the
calendar's in the first or the last days of most years. And the table of time zones is a library like any other: five
places stopped changing their clocks in 2026, and an older table is an hour off there."""

import ast
import subprocess
from datetime import datetime
from importlib import resources
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

ROOT = Path(__file__).resolve().parents[1]
#: Read as local time, whatever the machine's zone is.
NAIVE = {("datetime", "utcnow"), ("datetime", "utcfromtimestamp"), ("datetime", "today"), ("date", "today")}


def _sources():
    named = subprocess.run(["git", "ls-files", "*.py"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    return [one for one in named if not one.startswith(("tests/", "config/")) and "settings" not in one.lower()]


def _naive(tree) -> list[int]:
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        of = node.func.value
        owner = of.attr if isinstance(of, ast.Attribute) else getattr(of, "id", "")
        owner = {"dt": "datetime"}.get(owner, owner)
        said = (owner, node.func.attr)
        if said in NAIVE or (said == ("datetime", "now") and not node.args and not node.keywords):
            found.append(node.lineno)
        elif said == ("datetime", "fromtimestamp") and len(node.args) + len(node.keywords) < 2:
            found.append(node.lineno)
    return found


def test_no_clock_is_read_without_its_zone_and_no_week_s_year_is_written():
    sources = _sources()
    assert len(sources) > 100
    trees = {one: ast.parse((ROOT / one).read_text(encoding="utf-8")) for one in sources}
    assert {one: lines for one, tree in trees.items() if (lines := _naive(tree))} == {}
    weeks = {
        one: node.lineno for one, tree in trees.items() for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and "%G" in node.value and "%" in node.value}
    assert weeks == {}


def test_the_rule_finds_what_it_is_for():
    said = "import datetime\ndatetime.datetime.now()\ndatetime.date.today()\ndatetime.datetime.now(datetime.UTC)\nx.now()\n"
    assert _naive(ast.parse(said)) == [2, 3]


@pytest.mark.parametrize(("zone", "hours"), [
    ("America/Vancouver", -7), ("America/Edmonton", -6), ("America/Winnipeg", -5), ("Africa/Casablanca", 0)])
def test_the_table_of_time_zones_knows_who_stopped_changing_the_clock_in_2026(zone, hours):
    """The library's own table, which is used where the machine has none (Windows, a slim container)."""
    with resources.files("tzdata").joinpath("zoneinfo", *zone.split("/")).open("rb") as table:
        tz = ZoneInfo.from_file(table, key=zone)
    assert {datetime(2027, month, 15, tzinfo=tz).utcoffset().total_seconds() / 3600 for month in (1, 7)} == {hours}


def test_both_lists_of_packages_name_the_same_table():
    pins = {
        next(line for line in (ROOT / name).read_text(encoding="utf-8").splitlines() if line.startswith("tzdata=="))
        for name in ("requirements.txt", "requirements-dev.txt")}
    assert len(pins) == 1
