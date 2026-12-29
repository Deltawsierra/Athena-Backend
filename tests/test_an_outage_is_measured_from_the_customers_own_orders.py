"""How a business went on during an outage, from the orders the customer counted
(``assurance.records.outage_orders``, handed in through ``assurance.records.outages``)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from rest_framework.test import APIClient

from assurance.models import Deployment
from assurance.records import outage_orders as oo
from safety import stops

BERLIN = ZoneInfo("Europe/Berlin")
#: Tuesday, 1 December 2026, from 09:20 to 13:00 in Berlin: it touches four hours.
BEGAN, ENDED = datetime(2026, 12, 1, 9, 20, tzinfo=BERLIN), datetime(2026, 12, 1, 13, tzinfo=BERLIN)
NOW = datetime(2026, 12, 20, tzinfo=UTC)


def _rows(weeks=6, *, before=lambda week: 25, after=(10, 10, 24, 25, 26), normal=0, fallback=8, skip=()):
    """Each hour from 09:00 to 18:00 of the Tuesdays before, then the day itself."""
    rows = [
        {"time": (datetime(2026, 12, 1, hour) - timedelta(weeks=week)).isoformat(timespec="minutes"), "route": "normal", "count": before(week)}
        for week in range(1, weeks + 1) for hour in range(9, 18)]
    for hour in range(9, 13):
        if hour not in skip:
            time = f"2026-12-01T{hour:02d}:00"
            rows += [{"time": time, "route": "normal", "count": normal}, {"time": time, "route": "fallback", "count": fallback}]
    return rows + [{"time": f"2026-12-01T{hour}:00", "route": "normal", "count": count} for hour, count in enumerate(after, 13)]


def _answer(rows, **said):
    orders = oo.check({"time_zone": "Europe/Berlin", **said}, rows, NOW, from_file=False)
    return oo.answer(BEGAN.isoformat(), ENDED.isoformat(), orders)


def _limits(read) -> set[str]:
    return {one["key"] for one in read["limits"]}


def test_what_was_usual_done_and_missing_each_with_its_range_and_when_it_was_usual_again():
    # Totals of the six weeks over the four hours: 100, 104, 96, 100, 108, 92, the oldest last.
    read = _answer(_rows(before=lambda week: (25, 26, 24, 25, 27, 23)[week - 1]), value_per_order={"amount": "45.00", "currency": "EUR"})
    assert (read["hours"]["touched"], read["hours"]["counted"], read["hours"]["with_an_order"]) == (4, 4, 4)
    assert [read["usual"][name] for name in ("low", "middle", "high", "comparable_days")] == [92, 100, 108, 6]
    assert (read["done"]["normal"]["orders"], read["done"]["fallback"]["orders"], read["done"]["all"]) == (0, 32, 32)
    assert read["done"]["unknown"] == {"orders": None, "hours_counted": 0, "reads": "not known"}
    assert [read["missing"][name] for name in ("low", "middle", "high")] == [60, 68, 76]
    assert [read["kept_going"][name] for name in ("low", "middle", "high")] == [29.6, 32.0, 34.8]
    worth = read["value_of_what_is_missing"]
    assert ([worth[name] for name in ("low", "middle", "high")], worth["whose"]) == (
        ["2700.00", "3060.00", "3420.00"], "the customer's own value for one order")
    # 13:00 and 14:00 were still under the lowest week; 15:00, 16:00 and 17:00 were not.
    assert [read["back_to_usual"][name] for name in ("at_least_hours", "at_most_hours")] == [2.0, 3.0]
    assert {"fell_in_it", "may_come_later", "ordinary_unless_named"} <= _limits(read)


def test_too_few_weeks_give_no_number_and_a_named_day_is_no_ordinary_one():
    for read in (_answer(_rows(3)), _answer(_rows(4), not_ordinary=["2026-11-24"])):
        assert (read["usual"]["middle"], read["usual"]["why"], read["usual"]["comparable_days"]) == (None, "too_few_comparable_days", 3)
        assert (read["missing"]["reads"], read["kept_going"]["reads"], read["back_to_usual"]["reads"]) == ("not known",) * 3
        assert read["done"]["all"] == 32  # what was counted is still said
    assert _answer(_rows(3), value_per_order={"amount": "45", "currency": "EUR"})["value_of_what_is_missing"]["middle"] is None
    assert "an_unusual_day" in _limits(_answer(_rows(), not_ordinary=["2026-12-01"]))


def test_an_hour_nobody_counted_is_missing_and_never_none():
    read = _answer(_rows(skip=(11, 12)))
    assert (read["hours"]["counted"], read["hours"]["not_counted"]) == (2, 2)
    # Two hours are held to two hours of the weeks before, and what is usual in the others stands apart.
    assert (read["done"]["all"], read["usual"]["middle"], read["missing"]["middle"]) == (16, 50, 34)
    assert (read["usual_in_hours_not_counted"]["middle"], "hours_not_counted" in _limits(read)) == (50, True)
    none = _answer(_rows(skip=(9, 10, 11, 12)))
    assert (none["because"], none["done"], none["missing"]) == ("no_hour_counted", None, None)
    assert "rising" in _limits(_answer(_rows(before=lambda week: 30 - week)))


@pytest.mark.parametrize(("raw", "said"), [
    (b"time,route,count,customer\n2026-11-24T09:00,normal,4,Ada\n", "any other column"),
    (b"time,route,count\n2026-11-24T09:00,normal,4\n2026-11-24T09:00,normal,5\n", "line 3: that hour and route is given twice"),
    (b"time,route,count\n2026-11-24T09:10,normal,4\n", "line 2: a row is a whole hour"),
    (b"time,route,count\n2026-10-25T02:00,normal,4\n", "line 2: that hour came twice"),
    (b"time,route,count\n2026-11-24T09:00,normal,-4\n", "line 2: count is a whole number"),
    (b"time,route,count\n2026-11-24T09:00,Ada Example,4\n", "line 2: route is one of normal"),
    (b"\xff\xfe", "not text"), (b"", "the first line names"), (b"time,route,count\n", "no row"),
])
def test_a_file_that_cannot_be_read_whole_is_refused_without_repeating_it(raw, said):
    with pytest.raises(oo.OrdersRefused) as refused:
        oo.check({"time_zone": "Europe/Berlin"}, oo.rows_of_file(raw), NOW, from_file=True)
    assert said in str(refused.value) and "Ada" not in str(refused.value)


@pytest.mark.django_db
def test_an_admin_hands_a_file_in_and_only_who_may_read_the_system_reads_it():
    def client(name, role):
        user, one = get_user_model().objects.create_user(name, password=None, role=role), APIClient()
        one.force_authenticate(user=user)
        return user, one

    (ada, admin), (_, analyst), (_, other) = client("ada", "admin"), client("reader", "analyst"), client("other", "viewer")
    base = f"/api/assurance/deployments/{Deployment.objects.create(name='order desk', owner=ada).uuid}/outages/"
    # The dates are moved whole weeks back until the outage is in the past of the clock.
    late = max(0, (ENDED + timedelta(days=1) - datetime.now(UTC)).days // 7 + 1) if ENDED + timedelta(days=1) > datetime.now(UTC) else 0
    moved = timedelta(weeks=late)
    stated = {"system": "the order system", "began_at": (BEGAN - moved).isoformat(), "ended_at": (ENDED - moved).isoformat(),
              "source": "the order book", "counts": []}
    outage = admin.post(base, {"document": stated}, format="json").json()["outage"]
    assert outage["from_orders"] is None
    lines = [f"{(datetime.fromisoformat(row['time']) - moved).isoformat()},{row['route']},{row['count']}" for row in _rows()]
    file = "\n".join(["time,route,count", *lines]).encode()
    said = '{"time_zone": "Europe/Berlin", "why": "The orders were counted.", "supersedes": "%s"}' % outage["word"]["digest"]
    url = f"{base}{outage['outage']}/orders/"

    def post(one, **more):
        return one.post(url, {"file": SimpleUploadedFile("orders.csv", file), "said": said, **more}, format="multipart")

    assert (post(analyst).status_code, post(other).status_code, post(admin, note="x").json()["code"]) == (403, 404, "malformed")
    read = post(admin).json()["outage"]
    assert (read["word"]["version"], read["from_orders"]["done"]["all"], "orders" in read["document"]) == (2, 32, False)
    assert post(admin).json()["code"] == "supersedes_not_head"
    # The next word on the outage itself keeps the orders.
    more = {"outage": outage["outage"], "document": {**stated, "source": "both books"}, "why": "Named.", "supersedes": read["word"]["digest"]}
    assert admin.post(base, more, format="json").json()["outage"]["from_orders"]["rows"] == len(lines)
    page = analyst.get(url).json()
    assert (page["total"], page["rows"][0]["count"], other.get(url).status_code) == (len(lines), 25, 404)
    assert "deployment-outage-orders" in stops.NOT_STOPS and "deployment-outage-orders" not in stops.EXEMPT_ROUTES
