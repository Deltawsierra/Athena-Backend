"""A release lands paused while a later pause is outstanding: the plane and the core say the same.

Since Mythos-Core #92 an engine's governor lands a RELEASE paused, not running,
while a pause signed after the latest resume it accepted is outstanding. This
plane has always kept such a pause in force (a release lifts only stand-downs),
so until #92 the two disagreed: after a pause, a stand-down and a release the
plane served the pause and the engine ran until it restarted.

The core's answer key, ``tests/vectors/release-lands-paused-v1.json``, is
carried here byte for byte. Each case is served through this plane in order,
as operators do it (drafted, signed into force, the engine polling after each
step), and held both ways:

* core to plane: where the core says a pause is in force at the end, the plane
  has one in force, and the plane's answers applied by the pinned core's
  Governor -- live, and restarted on the last answer -- never end running;
* plane to core: where the plane has no pause in force, the core says none is,
  and the plane's answers bring the engine to the core's end state.

Where the two still differ the plane holds MORE, never less, and each such case
is named below (PLANE_HOLDS_MORE, PLANE_HOLDS_THE_STAND_DOWN) and pinned as it
stands, so a change in either direction is seen.
"""

import hashlib
import json
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.utils import timezone

from tests import test_a_stop_in_force_keeps_being_served as served
from tests.test_a_stop_in_force_keeps_being_served import ENGINE, _poll, _ring, _row, _sign
from tests.test_no_control_holds_back_a_stop import _admin, _client_for
from tests.test_no_control_holds_back_a_stop import configure, rates, service  # noqa: F401 - fixtures, used by name

VECTORS = Path(__file__).resolve().parent / "vectors" / "release-lands-paused-v1.json"
#: Byte for byte Mythos-Core's tests/vectors/release-lands-paused-v1.json at the pin (7ac8529).
VECTOR_SHA256 = "f100aa541bebb38eec00101a4c8cd8fc3f199b60d79288c82ad38468879f746e"
RULE = "a release lands paused while a pause signed after the last resume is outstanding"
REPO = Path(__file__).resolve().parent.parent

#: Cases the core lands running and this plane keeps a pause in force for. A pause
#: signed before the latest resume but signed into force after it is in force here
#: (only a resume drafted after a pause lifts it); the engine's governor counts the
#: resume, signed later, and a release lands it running. A live engine runs, as the
#: core says; an engine that restarts is served the pause and comes back paused.
PLANE_HOLDS_MORE = {
    "a pause signed before the last resume, presented after it",
    "the latest resume counts, not the last one presented",
}
#: Cases the core lands paused where this plane keeps the stand-down too. A pause
#: signed in the engine's future moves the plane's mark to that instant, so neither
#: the resume nor the release, both issued before it, is delivered: the engine is
#: left stood down, which holds more than the core's paused.
PLANE_HOLDS_THE_STAND_DOWN = {
    "a pause signed in the engine's future: a resume signed before the pause's own instant lifts it at once, "
    "not for a release",
    "an older pause presented after a later one moves nothing back",
}


def _vectors():
    return json.loads(VECTORS.read_text(encoding="utf-8"))


CASES = [(case, "lands_paused") for case in _vectors()["lands_paused"]] + [
    (case, "lands_running") for case in _vectors()["lands_running"]
]


@pytest.fixture()
def keys(settings):
    made = {f"op{n}": Ed25519PrivateKey.generate() for n in range(2)}
    settings.FAILSAFE_OPERATOR_KEYS = {name: key.public_key().public_bytes_raw().hex() for name, key in made.items()}
    settings.FAILSAFE_COMMAND_TTL_SECONDS = 600
    return made


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """The plane's clock, as test_a_stop_in_force_keeps_being_served keeps it:
    one second on at every draft, so the order commands are drafted in is the
    order the case presents them in."""
    real = timezone.now
    served._AHEAD[0] = 0.0
    monkeypatch.setattr(timezone, "now", lambda: real() + timedelta(seconds=served._AHEAD[0]))


@pytest.fixture()
def operator():
    return _client_for(_admin())


def _serve(operator, keys, monkeypatch, action, issued, ttl):
    """Draft ``action`` now, signed as issued at ``issued`` and expiring ``ttl``
    seconds after it (the case's instants), and sign it into force."""
    from failsafe import views

    real = views.make_draft

    def at(*args, **kwargs):
        draft = real(*args, **kwargs)
        draft["issued_at"] = issued.isoformat()
        draft["expires_at"] = (issued + timedelta(seconds=ttl)).isoformat()
        return draft

    monkeypatch.setattr(views, "make_draft", at)
    try:
        drafted = served._draft(operator, action)
    finally:
        monkeypatch.setattr(views, "make_draft", real)
    for name in keys:
        answer = _sign(operator, drafted, keys, name)
        assert answer.status_code == 200, answer.content
        if answer.data["status"] == "ready":
            return drafted
    raise AssertionError(f"{action} was not signed into force: {answer.data}")


def _run(case, keys, operator, monkeypatch):
    """Serve the case through the plane. Returns (whether a pause is in force
    here at the end, the state a live engine polling after each step ends in,
    the state an engine restarted on the last answer ends in)."""
    from mythos_core.failsafe import Command, Governor

    ttl = _vectors()["ttl_s"]
    base = timezone.now().replace(microsecond=0)
    live = Governor(engine_id=ENGINE, keyring=_ring(keys))
    pauses, answer = [], []
    for step in case["steps"]:
        drafted = _serve(operator, keys, monkeypatch, step["action"], base + timedelta(seconds=step["issued_s"]), ttl)
        if step["action"] == "pause":
            pauses.append(drafted)
        polled = _poll()
        assert polled.status_code == 200, polled.content[:300]
        answer = polled.json()
        for document in answer:
            live.apply(Command.from_dict(document), now=base.timestamp() + step["now_s"])
    restarted = Governor(engine_id=ENGINE, keyring=_ring(keys))
    for document in answer:
        restarted.apply(Command.from_dict(document), now=base.timestamp() + case["steps"][-1]["now_s"])
    in_force = any(_row(pause).in_force for pause in pauses)
    return in_force, live.state.value, restarted.state.value


def test_the_vectors_are_the_cores_byte_for_byte_and_name_the_rule():
    data = VECTORS.read_bytes()
    assert hashlib.sha256(data).hexdigest() == VECTOR_SHA256, "the vectors are not the core's at the pin"
    vectors = _vectors()
    assert vectors["schema"] == "mythos.release-lands-paused-vectors/v1" and vectors["rule"] == RULE
    assert (len(vectors["lands_paused"]), len(vectors["lands_running"])) == (9, 8)
    names = {case["name"] for case, _ in CASES}
    assert PLANE_HOLDS_MORE <= {c["name"] for c in vectors["lands_running"]}
    assert PLANE_HOLDS_THE_STAND_DOWN <= {c["name"] for c in vectors["lands_paused"]}
    assert len(names) == len(CASES)


def test_the_pinned_core_has_the_rule():
    """The governor this plane's tests replay through is the one that lands a
    release paused (an older pin has no such rule)."""
    from mythos_core.failsafe import commands

    assert commands.RELEASE_LANDS_PAUSED_RULE == RULE


@pytest.mark.django_db
@pytest.mark.usefixtures("rates")
@pytest.mark.parametrize("case,group", CASES, ids=[case["name"] for case, _ in CASES])
def test_the_plane_and_the_core_say_the_same_of_every_case(case, group, keys, operator, monkeypatch):
    in_force, live, restarted = _run(case, keys, operator, monkeypatch)
    name = case["name"]

    # Core to plane: a pause the core keeps outstanding is in force here, and the
    # plane's answers never let an engine run, live or restarted.
    if case["pause_in_force"]:
        assert in_force, f"the core keeps a pause outstanding and the plane lifted it: {name}"
        assert "running" not in (live, restarted), (name, live, restarted)
        expected = "stood_down" if name in PLANE_HOLDS_THE_STAND_DOWN else case["ends"]
        assert (live, restarted) == (expected, expected), (name, live, restarted)
        return

    # Plane to core: no pause in force here means none is outstanding in the core,
    # and the plane's answers end the engine where the core says.
    assert live == case["ends"], (name, live)
    if name in PLANE_HOLDS_MORE:
        assert in_force, f"the plane no longer holds this pause: {name} (say so, it is less held)"
        assert restarted == "paused", (name, restarted)
    else:
        assert not in_force, f"the plane holds a pause the core does not and is not named: {name}"
        assert restarted == case["ends"], (name, restarted)


@pytest.mark.django_db
@pytest.mark.usefixtures("rates")
def test_the_pause_row_says_an_engine_on_this_core_lands_paused(keys, operator):
    """After a pause, a stand-down and a release, the pause's row on the state
    view says what is true now: an engine on this core lands paused on the
    release, and one on an older core may be running until it restarts."""
    from tests.test_a_stop_in_force_keeps_being_served import _signed

    pause = _signed(operator, "pause", keys)
    _signed(operator, "stand_down", keys)
    _signed(operator, "release", keys)
    state = operator.get(f"/api/failsafe/state/?engine_id={ENGINE}").data
    (row,) = [r for r in state["ready"] if r["uuid"] == pause["uuid"]]
    note = row["in_force_note"]
    assert "Mythos-Core 7ac8529 or later" in note and "lands paused" in note, note
    assert "older core" in note and "may be running" in note, note


def test_the_readme_says_the_plane_and_the_core_agree():
    text = (REPO / "README.md").read_text(encoding="utf-8")
    assert "Making the two agree is the owner's choice" not in text
    assert "release-lands-paused-v1.json" in text
