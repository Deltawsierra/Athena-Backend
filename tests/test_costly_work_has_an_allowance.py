"""Costly work has an allowance the operator sets, taken before the work starts.

``safety.work_limits``: a limit on what scans, simulations and printed reports may cost in a span
of time, for everybody together or for each account. It watches until it is told to enforce, it
never reads an unknown count as zero, and no stop meets it.
"""

from __future__ import annotations

import json
import types

import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.urls import get_resolver, resolve
from rest_framework.test import APIClient

from safety import stops, throttling, work_limits
from safety.models import WorkTaken
from tests.test_no_control_holds_back_a_stop import walk

SCAN = "11111111-2222-4333-8444-555555555555"
#: Costly, and answered at once in a test: there is no such scan. A 404 was let through.
PDF = f"/api/pentest/scans/{SCAN}/pdf/"
ACTION = "GET pentest:download_scan_pdf"
HOUR = 3600

pytestmark = pytest.mark.django_db


def _limit(name="reports", per="tenant", most=5, price=1, action=ACTION, **more):
    return {"id": name, "actions": [f"athena {action}"], "per": [per], "window_s": HOUR,
            "most": most, "unit": "units", "price": price, **more}


@pytest.fixture
def limited(tmp_path, monkeypatch):
    """Sets the operator's file, read afresh, and whether it is enforced."""
    file = tmp_path / "limits.json"
    monkeypatch.setenv(work_limits.FILE_ENV, str(file))

    def set_(*limits, enforce=True, raw=None):
        document = {"schema": work_limits.SCHEMA, "tenants": {"acme": {"limits": list(limits)}}}
        file.write_text(json.dumps(document) if raw is None else raw, encoding="utf-8")
        monkeypatch.setattr(work_limits, "FILE", work_limits.LimitsFile())
        monkeypatch.setenv(work_limits.ENFORCE_ENV, "1" if enforce else "")

    return set_


def _client(name="who-works"):
    user, _ = get_user_model().objects.get_or_create(username=name, defaults={"role": "admin"})
    client = APIClient()
    client.force_authenticate(user)
    return client


def _asks(client, times=1):
    return [client.get(PDF).status_code for _ in range(times)]


def test_the_route_these_tests_ask_is_the_one_they_limit():
    assert resolve(PDF).view_name == "pentest:download_scan_pdf"


def test_twenty_accounts_share_one_allowance(limited):
    limited(_limit(most=5))
    answers = [_asks(_client(f"worker-{n}"))[0] for n in range(20)]
    assert answers == [404] * 5 + [429] * 15


def test_one_account_does_not_eat_another_s(limited):
    limited(_limit(per="caller", most=2))
    assert _asks(_client("one"), 3) == [404, 404, 429]
    assert _asks(_client("two"), 3) == [404, 404, 429]


def test_a_refusal_names_the_limit_what_was_used_and_when_to_ask_again(limited, monkeypatch):
    monkeypatch.setattr(work_limits.time, "time", lambda: 10 * HOUR + 600.0)
    limited(_limit(most=5, price=3))
    client = _client()
    assert _asks(client) == [404]
    answer = client.get(PDF)
    assert answer.status_code == 429 and answer["Retry-After"] == "6600"
    said = answer.json()
    assert said["field"] == "limit" and "Nothing was started" in said["detail"]
    assert said["limit"] == {
        "id": "reports", "per": ["tenant"], "window_s": HOUR, "most": 5, "unit": "units",
        "count": 3, "requested": 3, "retry_after_s": 6600,  # the window after next
    }


def test_no_span_of_the_window_holds_more_than_the_allowance(limited, monkeypatch):
    at = [10 * HOUR + 3500.0]
    monkeypatch.setattr(work_limits.time, "time", lambda: at[0])
    limited(_limit(most=4))
    client = _client()
    assert _asks(client, 5) == [404] * 4 + [429]
    at[0] += 200  # a new window by the clock, and the same hour to the customer
    assert _asks(client) == [429]
    at[0] += HOUR
    assert _asks(client) == [404]


def test_the_price_is_taken_from_every_limit_or_from_none(limited):
    limited(_limit("each", per="caller", most=100), _limit("together", most=1))
    client = _client()
    assert _asks(client, 3) == [404, 429, 429]
    assert dict(WorkTaken.objects.values_list("limit", "taken")) == {"each": 1, "together": 1}


def test_what_was_taken_stays_taken_when_the_work_fails(limited):
    limited(_limit(most=2))
    assert _asks(_client(), 3) == [404, 404, 429]  # each a report that could not be made


@pytest.mark.parametrize(
    ("data", "cost"),
    [({"draws": 10}, 20), ({"draws": 10.2}, 21), ({"draws": 0}, 2), ({"draws": -5}, 2),
     ({"draws": 10**9}, 50), ({}, 50), ({"draws": "10"}, 50), ({"draws": True}, 50),
     ({"draws": float("nan")}, 50), ({"draws": None}, 50), ([], 50)],
)
def test_the_operator_s_price_holds_and_a_size_that_cannot_be_read_costs_the_most(data, cost):
    raw = _limit(price=2, size_at="/action/arguments/draws", price_at_most=50)
    (limit,) = work_limits.parse(_file(raw))
    assert limit.cost(types.SimpleNamespace(data=data)) == cost


def test_it_watches_first_and_says_what_it_would_have_refused(limited, caplog, capsys):
    limited(_limit(most=2), enforce=False)
    assert _asks(_client(), 4) == [404] * 4
    assert caplog.text.count("would have been refused by limit 'reports'") == 2
    call_command("work_limits")
    said = capsys.readouterr().out
    assert "Watching only" in said and "reports, everybody: 4 of 2 units" in said
    assert "went over 2 time(s)" in said


def test_a_count_that_cannot_be_read_is_never_read_as_zero(limited, monkeypatch):
    def broken(*_args):
        raise RuntimeError("the table is not there")

    limited(_limit())
    monkeypatch.setattr(work_limits, "_take", broken)
    answer = _client().get(PDF)
    assert answer.status_code == 503 and answer["Retry-After"] == "5"
    assert answer.json()["label"] == "incomplete-evidence"
    limited(_limit(), enforce=False)
    assert _asks(_client()) == [404]


def test_a_file_that_cannot_be_read_holds_costly_work_and_nothing_else(limited):
    limited(raw="{")
    client = _client()
    assert client.get(PDF).status_code == 503
    assert client.get("/api/pentest/scans/").status_code == 200


def test_work_no_limit_names_is_not_counted(limited):
    limited(_limit(action="POST pentest:run_pentest_scan", most=1))
    assert _asks(_client(), 3) == [404] * 3
    assert not WorkTaken.objects.exists()


def test_with_no_file_nothing_is_counted(monkeypatch):
    monkeypatch.delenv(work_limits.FILE_ENV, raising=False)
    monkeypatch.setattr(work_limits, "FILE", work_limits.LimitsFile())
    assert _asks(_client(), 3) == [404] * 3
    assert not WorkTaken.objects.exists()


# ------------------------------------------------------------------- the stops
def test_no_stop_asks_for_an_allowance_or_waits_for_its_count(limited, monkeypatch):
    from assurance.models import Deployment

    def asked(*_args, **_kwargs):
        raise AssertionError("a stop asked for an allowance")

    limited(raw="{")  # and nobody can read what is allowed
    client = _client()
    deployment = Deployment.objects.create(name="d", owner=get_user_model().objects.get())
    monkeypatch.setattr(work_limits, "take", asked)
    path = f"/api/assurance/deployments/{deployment.uuid}/recompute/"
    assert client.post(path, {"paused": True}, format="json").status_code == 200
    assert client.post(f"/api/pentest/scans/{SCAN}/stop/", {}, format="json").status_code == 404
    with pytest.raises(AssertionError, match="asked for an allowance"):
        client.get(PDF)


def test_every_route_a_limit_may_name_is_served_is_no_stop_and_is_asked_by_the_throttle():
    served = walk(get_resolver().url_patterns)
    for action in work_limits.COSTLY:
        method, name = action.split(" ", 1)
        assert name in served and method in served[name]["methods"], action
        assert name not in stops.EXEMPT_ROUTES, action
        for callback in served[name]["callbacks"]:
            view = getattr(callback, "cls", None) or getattr(callback, "view_class", None)
            assert throttling.StopExemptUserRateThrottle in view.throttle_classes, action


def test_every_simulation_can_be_limited():
    """A route that runs one is wrapped by ``capacity.capped``. One added later belongs here."""
    capped = {
        f"POST {name}" for name, entry in walk(get_resolver().url_patterns).items()
        for callback in entry["callbacks"]
        if getattr(getattr(getattr(callback, "cls", None), "post", None), "__qualname__", "").startswith("capped")
        or name.endswith(("-simulate", "-scenario-refresh"))
    }
    assert capped and capped <= work_limits.COSTLY


# -------------------------------------------------------------------- the file
def _file(*limits, **more):
    return json.dumps(
        {"schema": work_limits.SCHEMA, "tenants": {"acme": {"limits": list(limits)}}, **more}
    ).encode()


def test_the_gate_s_own_limits_in_the_same_file_are_left_to_it():
    gates = {"id": "refunds", "actions": ["refund.create"], "per": ["task"],
             "most": {"minor_units": 50000, "currency": "USD"}}
    for_all = {"id": "calls", "per": ["task"], "most": 200, "unit": "tool_calls"}
    assert [limit.id for limit in work_limits.parse(_file(gates, _limit(), for_all))] == ["reports"]


@pytest.mark.parametrize(
    ("limit", "says"),
    [
        (_limit(action="POST pentest:stop_pentest_scan"), "no stop is limited"),
        (_limit(action="POST deployment-recompute"), "no stop is limited"),
        (_limit(action="GET pentest:list_pentest_scans"), "no costly work"),
        (_limit(per="task"), "'per' must be"),
        (_limit(most=0), "'most' must be"),
        (_limit(most=2.5), "'most' must be"),
        (_limit(price=0), "'price' must be"),
        (_limit(window_s=5), "'window_s' must be"),
        (_limit(size_at="/action/arguments/x"), "together, or neither"),
        (_limit(size_at="/x", price_at_most=9), "must begin with '/action/arguments/'"),
        (_limit(price=5, size_at="/action/arguments/x", price_at_most=4), "'price_at_most' must be"),
        (_limit(priority="critical"), "unknown field"),
        ({**_limit(), "actions": [f"athena {ACTION}", "refund.create"]}, "write two limits"),
    ],
)
def test_a_limit_nobody_can_be_held_to_is_refused_with_its_file(limit, says):
    with pytest.raises(work_limits.LimitsFileError, match=says):
        work_limits.parse(_file(limit))


def test_a_file_that_is_not_one_is_refused():
    for raw in (b"", b"[]", b"{", b'{"schema": "x"}', _file(_limit(), _limit()),
                b'{"schema": "achilles.limits/1", "schema": "achilles.limits/1", "tenants": {}}'):
        with pytest.raises(work_limits.LimitsFileError):
            work_limits.parse(raw)
    two = json.dumps({"schema": work_limits.SCHEMA, "tenants": {"a": {"limits": []}, "b": {}}}).encode()
    with pytest.raises(work_limits.LimitsFileError, match="ATHENA_LIMITS_TENANT"):
        work_limits.parse(two)
    assert work_limits.parse(two, "a") == ()


def test_a_changed_file_is_in_force_without_a_restart(limited, monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(work_limits.time, "monotonic", lambda: clock[0])
    limited(_limit(most=1))
    client = _client()
    assert _asks(client, 2) == [404, 429]
    file = work_limits.os.environ[work_limits.FILE_ENV]
    with open(file, "wb") as out:
        out.write(_file(_limit(most=1000)))
    clock[0] += work_limits.LOOK_AGAIN_S
    assert _asks(client) == [404]
