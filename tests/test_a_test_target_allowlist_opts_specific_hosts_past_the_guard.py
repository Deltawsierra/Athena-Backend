"""A test-only allowlist opts specific hosts past the backend's scope guard.

The backend refuses loopback and internal targets (``target_is_out_of_bounds``),
so the assurance flow cannot run against a deliberately vulnerable test target
(Minotaur) that is reachable only on loopback. An operator may name specific
hosts in the ``ATHENA_PENTEST_TEST_TARGETS`` environment variable -- a
comma-separated list of ``host`` or ``host:port`` entries -- to permit exactly
those. It is a testing affordance: EMPTY by default (so every check is unchanged
and loopback/internal stay refused), never widening scope for a host not named,
and every permitted target is logged.

These tests hold the shipped default behaviour (loopback and internal refused)
and pin the opt-in: only the listed host, only logged, never anything else.

Listing a host never reaches a cloud's metadata service or a link-local address:
that is Mythos-Core's own rule for what no entry enables, asked here of the host as
it is written and of every address it resolves to when it is looked at.

Hermetic: every name is looked up in the ``resolver`` table, so nothing leaves the
process.
"""

import logging

import pytest

from pentest import views
from tests import test_the_target_guard_decides_on_the_host_the_client_dials as guard
from tests.test_the_target_guard_decides_on_the_host_the_client_dials import resolver  # noqa: F401 - a fixture, by name

LOOPBACK = "http://127.0.0.1:8100/"


@pytest.fixture(autouse=True)
def _default_is_empty(monkeypatch, resolver):  # noqa: F811 - the fixture, by name
    """Every test starts from the shipped default: the env var unset."""
    monkeypatch.delenv(views.TEST_TARGETS_ENV, raising=False)


def test_loopback_and_internal_are_refused_by_default():
    """With no allowlist (the default), the guard is exactly as before."""
    assert views.target_is_out_of_bounds(LOOPBACK)
    assert views.target_is_out_of_bounds("http://10.0.0.5/")
    assert views.target_is_out_of_bounds("http://169.254.169.254/")
    assert views.target_is_out_of_bounds("http://[::1]/")


def test_an_opted_in_host_port_is_permitted(monkeypatch):
    monkeypatch.setenv(views.TEST_TARGETS_ENV, "127.0.0.1:8100")
    assert views.target_is_out_of_bounds(LOOPBACK) is None


def test_an_opted_in_host_is_permitted_on_any_port(monkeypatch):
    monkeypatch.setenv(views.TEST_TARGETS_ENV, "127.0.0.1")
    assert views.target_is_out_of_bounds("http://127.0.0.1:8100/") is None
    assert views.target_is_out_of_bounds("http://127.0.0.1:9100/") is None


def test_a_host_not_on_the_allowlist_is_still_refused(monkeypatch):
    """The opt-in is exact: a different port, a different host, or another
    spelling of loopback that the operator did not list is refused as before."""
    monkeypatch.setenv(views.TEST_TARGETS_ENV, "127.0.0.1:8100")
    assert views.target_is_out_of_bounds("http://127.0.0.1:9999/")  # wrong port
    assert views.target_is_out_of_bounds("http://10.0.0.5/")        # other internal host
    assert views.target_is_out_of_bounds("http://[::1]/")           # loopback not listed


def test_the_allowlist_is_whitespace_and_case_tolerant(monkeypatch):
    monkeypatch.setenv(views.TEST_TARGETS_ENV, "  127.0.0.1:8100 , Minotaur.Local  ")
    assert views.target_is_out_of_bounds("http://127.0.0.1:8100/") is None
    assert views.target_is_out_of_bounds("http://minotaur.local/") is None


def test_a_blank_allowlist_changes_nothing(monkeypatch):
    monkeypatch.setenv(views.TEST_TARGETS_ENV, "   ,  , ")
    assert views.target_is_out_of_bounds(LOOPBACK)


def test_a_malformed_port_is_refused_not_opted_in(monkeypatch):
    """A host-only allowlist must not opt in a URL whose port cannot be parsed
    (``:99999``, ``:+80``, a non-ASCII digit): accessing the port raises, and the
    URL falls through to the guard, which refuses it -- it is never permitted."""
    monkeypatch.setenv(views.TEST_TARGETS_ENV, "127.0.0.1")
    for bad in ("http://127.0.0.1:99999/", "http://127.0.0.1:+80/", "http://127.0.0.1:8٠/"):
        assert views.target_is_out_of_bounds(bad), bad


def test_a_permitted_target_is_logged(monkeypatch, caplog):
    monkeypatch.setenv(views.TEST_TARGETS_ENV, "127.0.0.1:8100")
    with caplog.at_level(logging.WARNING, logger="pentest.views"):
        assert views.target_is_out_of_bounds(LOOPBACK) is None
    assert any(
        views.TEST_TARGETS_ENV in record.getMessage() for record in caplog.records
    ), "a permitted test target must be logged with the env var that permitted it"


# ------------------------------------------- what listing a host never reaches


def _listed(monkeypatch, url):
    """The guard's answer for ``url`` with its host listed exactly as the URL writes it."""
    monkeypatch.setenv(views.TEST_TARGETS_ENV, views.urlparse(url).hostname)
    return views.target_is_out_of_bounds(url)


@pytest.mark.parametrize("host", [
    "169.254.169.254", "169.254.170.2", "169.254.1.1",  # metadata, credentials, and any other link-local
    "2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "169.254.43518",  # the first, spelled as a number
    "[fe80::1]", "[fe80::a9fe:a9fe]", "[fd00:ec2::254]",
    "[::ffff:169.254.169.254]", "[::ffff:a9fe:a9fe]", "[::a9fe:a9fe]",  # IPv4 written in IPv6, each way there is
    "[64:ff9b::a9fe:a9fe]", "[64:ff9b:1::a9fe:a9fe]", "[::ffff:0:a9fe:a9fe]", "[2002:a9fe:a9fe::1]",
    "168.63.129.16", "100.100.100.200",  # metadata outside the link-local range
])
@pytest.mark.parametrize("port", ["", ":8100"])
def test_a_listed_metadata_or_link_local_address_is_refused_however_it_is_written(monkeypatch, host, port):
    why = _listed(monkeypatch, f"http://{host}{port}/latest/")
    assert why and why.startswith("The target cannot be scanned: "), why
    monkeypatch.setenv(views.TEST_TARGETS_ENV, f"{host.strip('[]')}:8100")
    assert views.target_is_out_of_bounds(f"http://{host}:8100/")


@pytest.mark.parametrize("answers", [
    ("169.254.169.254",), ("169.254.1.1",), ("fe80::1",), ("fd00:ec2::254",), ("::ffff:a9fe:a9fe",),
    (guard.PUBLIC, "169.254.1.1"), ("127.0.0.1", "169.254.169.254"),  # beside an address that may be reached
])
def test_a_listed_name_is_refused_for_any_such_address_it_resolves_to(monkeypatch, answers):
    """One beside a good address is refused too: the engine looks the name up again itself."""
    monkeypatch.setitem(guard.NAMES, "target.test", answers)
    assert _listed(monkeypatch, "http://target.test/")


@pytest.mark.parametrize("name", ["metadata.google.internal", "metadata", "instance-data"])
@pytest.mark.parametrize("resolves", [True, False])
def test_a_clouds_own_name_for_its_metadata_is_refused_whether_or_not_it_resolves_here(monkeypatch, name, resolves):
    if not resolves:
        monkeypatch.delitem(guard.NAMES, name)
    assert _listed(monkeypatch, f"http://{name}/")


def test_a_listed_name_is_judged_by_what_it_resolves_to_now(monkeypatch):
    monkeypatch.setitem(guard.NAMES, "target.test", ("127.0.0.1",))
    assert _listed(monkeypatch, "http://target.test/") is None
    monkeypatch.setitem(guard.NAMES, "target.test", ("169.254.169.254",))
    assert _listed(monkeypatch, "http://target.test/")


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://127.0.0.1:8100/", "http://[::1]:8100/", "http://2130706433/", "http://localhost/",
    "http://10.0.0.5/", "http://192.168.1.4/", "http://[fd12:3456::1]/", "http://93.184.216.34/",
])
def test_loopback_and_every_other_listed_host_go_on_as_before(monkeypatch, url):
    monkeypatch.setitem(guard.NAMES, "localhost", ("127.0.0.1", "::1"))
    assert _listed(monkeypatch, url) is None


def test_a_listed_name_that_does_not_resolve_here_goes_on_as_before(monkeypatch, caplog):
    """The engine may resolve a name this service cannot, and holds it to its own policy."""
    with caplog.at_level(logging.WARNING, logger="pentest.views"):
        assert _listed(monkeypatch, "http://only-the-engine-knows-it.test/") is None
    assert "permitted by" in caplog.text


def test_a_refused_listed_host_is_not_said_to_be_permitted(monkeypatch, caplog):
    with caplog.at_level(logging.WARNING, logger="pentest.views"):
        assert _listed(monkeypatch, "http://169.254.169.254/")
    assert "permitted by" not in caplog.text
