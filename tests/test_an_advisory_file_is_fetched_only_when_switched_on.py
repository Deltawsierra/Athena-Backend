"""The public advisory files are fetched only where that is switched on, and no stop waits.

Held here, against servers of this file's own on loopback: with the switch off nothing is
sent; with it on, one address is asked for one file, with no component, credential or cookie;
what arrives is held to the bounds a carried file is held to, and what does not arrive leaves
the copy in force as it was; and while a fetch hangs, a claim is taken down and an engine hears
a Stop.

Every package and advisory here is invented.
"""

from __future__ import annotations

import ast
import inspect
import io
import socket
import threading
import time
from urllib.parse import urlsplit

import pytest
import requests
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection

from assurance.advisories import fetch, holdings, osv
from assurance.advisories.models import AdvisoryCopy
from assurance.models import AssuranceClaim
from safety import outbound
from tests import (
    test_a_component_list_and_an_advisory_copy_are_kept_as_they_came as kept,
)
from tests import test_no_stop_waits_on_a_claims_file as fence
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import (
    _claim,
    _ready_with_footings,
    _take_down,
)
from tests.test_a_hung_recompute_never_holds_a_take_down import LANDS_WITHIN, _warm
from tests.test_an_advisory_copy_is_read_within_its_bounds_or_refused import (
    _record,
    _zip,
)
from tests.test_no_outbound_call_follows_a_redirect_or_reads_the_environment import (
    Recorder,
)

folder = kept.folder
FILE = _zip([_record(id="MADEUP-1", aliases=[], modified="2026-12-24T00:00:00Z")]).getvalue()


@pytest.fixture
def served(monkeypatch):
    """A server that answers with ``served.answer``, and the fetch pointed at it."""
    server = Recorder(lambda *_asked: (200, {"Content-Type": "application/zip"}, FILE))
    monkeypatch.setattr(fetch, "ADDRESS", f"{server.base}/{{ecosystem}}/all.zip")
    monkeypatch.setenv(fetch.SWITCH, "on")
    yield server
    server.close()


def _run(*arguments):
    out = io.StringIO()
    call_command("fetch_advisories", *arguments, stdout=out)
    return out.getvalue()


# ------------------------------------------------------------------ what is asked, and when


@pytest.mark.django_db
@pytest.mark.parametrize("value", [None, "", "off", "1", "true", "yes"])
def test_nothing_is_sent_and_nothing_recorded_until_it_is_switched_on(folder, served, monkeypatch, value):
    if value is None:
        monkeypatch.delenv(fetch.SWITCH)
    else:
        monkeypatch.setenv(fetch.SWITCH, value)
    with pytest.raises(CommandError, match="fetching is off"):
        _run("PyPI")
    assert served.seen == [] and not AdvisoryCopy.objects.exists() and list(folder.iterdir()) == []


def test_it_is_off_as_delivered_and_names_one_address():
    assert fetch.switched_on() is False
    address = urlsplit(fetch.ADDRESS)
    assert (address.scheme, address.query, address.username) == ("https", "", None) and "{" not in address.netloc
    assert fetch.ADDRESS.count("{") == 1 and "{ecosystem}" in fetch.ADDRESS
    source = inspect.getsource(fetch)
    assert source.count("https://") == 1, "and no other"
    for elsewhere in ("https://elsewhere.example/PyPI/all.zip", "../PyPI", "@elsewhere.example/PyPI", "Maven"):
        with pytest.raises(ValueError, match="not read"):
            fetch.ask(elsewhere, io.BytesIO(), most=1)


@pytest.mark.django_db
def test_one_file_is_asked_for_by_its_ecosystem_and_nothing_else_is_said(folder, served):
    kept._list(kept.Deployment.objects.create(name="d", owner=kept.User.objects.create_user("ada")), [("orrery", "1.0")])
    said = _run("PyPI", "npm", "PyPI")
    assert [(method, path) for method, path, _headers in served.seen] == [("GET", "/PyPI/all.zip"), ("GET", "/npm/all.zip")]
    for _method, _path, headers in served.seen:
        assert set(headers) <= {"Host", "User-Agent", "Accept", "Accept-Encoding", "Connection"}, headers
    assert served.bodies == [b"", b""] and "orrery" not in said
    row = holdings.in_force("PyPI")
    assert (row.brought_by, row.recorded_by_ref, row.records) == ("fetch", "", 1)
    assert holdings.path_of(row).read_bytes() == FILE
    with pytest.raises(CommandError, match="nothing was sent"):
        _run("Maven")
    assert len(served.seen) == 2


@pytest.mark.django_db
def test_with_no_ecosystem_named_every_one_that_is_read_is_asked_for(folder, served):
    _run()
    assert [path for _method, path, _headers in served.seen] == [f"/{one}/all.zip" for one in osv.ECOSYSTEMS]


# ------------------------------------------------------------------ what arrives


def _cut(connection_, _address):
    connection_.recv(4096)
    connection_.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" + FILE)
    connection_.close()


def _drip(connection_, _address):
    connection_.recv(4096)
    connection_.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n")
    try:
        for _ in range(2_000):
            connection_.sendall(b"x")
            time.sleep(0.02)
    except OSError:
        pass


def _untold(connection_, _address):
    connection_.recv(4096)
    connection_.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + FILE)
    connection_.close()


def _raw(monkeypatch, answer):
    """A server of one raw answer, for what an HTTP server would not send."""
    listening = socket.create_server(("127.0.0.1", 0))

    def serve():
        try:
            while True:
                answer(*listening.accept())
        except OSError:
            return

    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.setattr(fetch, "ADDRESS", f"http://127.0.0.1:{listening.getsockname()[1]}/{{ecosystem}}/all.zip")
    return listening


@pytest.mark.django_db
@pytest.mark.parametrize("answer, why", [
    ((404, {}, FILE), "not_answered"),
    ((307, {"Location": "http://127.0.0.1:1/x"}, b""), "not_answered"),
    ((206, {}, FILE), "not_answered"),
    ((200, {}, b"<html>sign in</html>"), "not_an_archive"),
])
def test_an_answer_that_is_not_the_file_leaves_the_copy_in_force(folder, served, answer, why):
    held = kept._keep([kept.OLD])
    names = {path.name for path in folder.iterdir()}
    served.answer = lambda *_asked: answer
    with pytest.raises(CommandError, match="1 file.*not taken in: PyPI"):
        _run("PyPI")
    assert AdvisoryCopy.objects.first().why == why and why in holdings.REFUSALS
    assert holdings.in_force("PyPI") == held and {path.name for path in folder.iterdir()} == names


@pytest.mark.django_db
def test_a_file_cut_short_or_dripped_or_past_its_bound_is_not_taken_in(folder, served, monkeypatch):
    for answer in (_cut, _drip):
        listening = _raw(monkeypatch, answer)
        monkeypatch.setattr(fetch, "TOTAL_SECONDS", 1.0)
        began = time.monotonic()
        [row] = fetch.fetch(["PyPI"])
        assert (row.state, row.why) == ("refused", "not_answered") and time.monotonic() - began < LANDS_WITHIN
        listening.close()
    assert list(folder.iterdir()) == []


def test_a_file_past_its_bound_is_not_written_past_it_whether_its_length_is_told_or_not(served, monkeypatch):
    listening = _raw(monkeypatch, _untold)
    untold = f"http://127.0.0.1:{listening.getsockname()[1]}/"
    for url, before in ((served.base, 0), (untold, len(FILE) - 1)):
        into = io.BytesIO()
        with pytest.raises(outbound.AnswerTooLarge):
            outbound.download(url, into, total=30, limit=len(FILE) - 1, timeout=5)
        assert len(into.getvalue()) <= before
        into = io.BytesIO()
        assert outbound.download(url, into, total=30, limit=len(FILE), timeout=5) == 200
        assert into.getvalue() == FILE
    listening.close()


def test_a_disk_that_is_full_is_the_caller_s_own_failure_and_not_the_address_s(served):
    class Full(io.BytesIO):
        def write(self, _piece):
            raise OSError(28, "No space left on device")

    with pytest.raises(OSError, match="No space left") as caught:
        outbound.download(served.base, Full(), total=30, limit=1 << 20, timeout=5)
    assert not isinstance(caught.value, requests.RequestException)
    assert not [one for one in threading.enumerate() if one.name == outbound.TOTAL_TIMER_NAME]


def test_an_address_that_nobody_answers_is_said_without_it(served):
    served.close()
    with pytest.raises(requests.RequestException) as caught:
        outbound.download(f"{served.base}/PLANTED", io.BytesIO(), total=5, limit=1, timeout=1)
    assert "PLANTED" not in repr(caught.value) + str(caught.value.__cause__)


# ------------------------------------------------------------------ no stop waits on it


@pytest.mark.django_db(transaction=True)
def test_a_stop_lands_while_a_fetch_hangs(folder, served, monkeypatch):
    """The address takes the request and never answers. Meanwhile a claim is taken down, and an
    engine is sent a Stop on the lane every Stop takes."""
    asked, held_open, said, inside = threading.Event(), [], [], []

    def hang(connection_, _address):
        connection_.recv(4096)
        held_open.append(connection_)
        asked.set()

    def watched(*arguments, real=fetch.ask, **named):
        inside.append(connection.in_atomic_block)
        return real(*arguments, **named)

    monkeypatch.setattr(fetch, "ask", watched)

    listening = _raw(monkeypatch, hang)
    dep, claim = _ready_with_footings()
    claims = [claim, _claim(dep, 11), _claim(dep, 12)]
    _warm(dep, claim)
    engine = Recorder()

    def fetching():
        try:
            for _row in fetch.fetch(["PyPI"]):
                said.append(_row.why)
        finally:
            connection.close()

    thread = threading.Thread(target=fetching, daemon=True)
    thread.start()
    try:
        assert asked.wait(LANDS_WITHIN), "the fetch never asked"
        for one in claims:
            began = time.monotonic()
            answer, _sqls = _take_down(dep, one, AssuranceClaim.ClaimStatus.REVOKED)
            assert answer.status_code == 200 and time.monotonic() - began < LANDS_WITHIN
            assert thread.is_alive(), "the fetch still hangs"
        assert outbound.post(f"{engine.base}/api/scans/x/stop", engine=True, json={}, timeout=5).status_code == 200
        assert thread.is_alive() and said == [] and engine.seen[0][0] == "POST"
    finally:
        for one in held_open:
            one.close()
        thread.join(LANDS_WITHIN)
        listening.close()
        engine.close()
    assert not thread.is_alive() and (said, inside) == (["not_answered"], [False])


def test_what_a_stop_is_sent_through_calls_nothing_of_the_download():
    """The functions a Stop goes through name neither the download nor its writer."""
    tree = ast.parse(inspect.getsource(outbound))
    functions = {node.name: ast.unparse(node) for node in tree.body if isinstance(node, ast.FunctionDef)}
    reached, asked = set(), ["get", "post"]
    while asked:
        name = asked.pop()
        if name in functions and name not in reached:
            reached.add(name)
            asked.extend(node.id for node in ast.walk(ast.parse(functions[name])) if isinstance(node, ast.Name))
    assert {"_send", "_send_withheld", "_send_within", "session"} <= reached
    assert not {"download", "_write_within"} & reached


def test_nothing_a_stop_runs_through_loads_the_fetch(monkeypatch):
    monkeypatch.setattr(fence, "FENCED", ("assurance.advisories.fetch",))
    sources = fence._sources()
    assert fence._fenced_paths(sources, fence._stop_modules(sources)) == []
    named = {name for name, (_package, source) in sources.items() if "advisories import fetch" in source}
    assert named == {"assurance.management.commands.fetch_advisories"}, "one command calls it, and nothing else"
