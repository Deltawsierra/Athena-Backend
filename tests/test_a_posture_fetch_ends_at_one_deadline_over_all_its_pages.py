"""One posture fetch, over every page of it, ends at one deadline, and a fetch that ran
out of it is unknown.

A posture read had a limit on each socket operation and none on the whole: a source that
drips a byte at a time held it for as long as it liked, and so did one whose pages each
came in time. A fetch now has the limit a connector's request has
(``ASSURANCE_CONNECTOR_DEADLINE_SECONDS``), name resolution included, for its first page
and those after it together. Proved against a source on loopback. SYNTHETIC.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from assurance.posture.base import STATUS_PASS, STATUS_UNKNOWN, RequestsFetcher
from tests.test_a_posture_answer_that_is_part_of_the_whole_never_passes import WHOLE
from tests.test_posture import _by_check, _configured_cloud

READS = list(WHOLE["cloud"])


class Source:
    """A posture source on loopback. ``answer(resource, page)`` gives a body and the
    seconds its bytes are spread over; ``asked`` keeps each ``(resource, page)``."""

    def __init__(self, answer):
        self.asked = []
        source = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                url = urlsplit(self.path)
                page = int(parse_qs(url.query).get("NextToken", ["1"])[0])
                source.asked.append((url.path.strip("/"), page))
                body, seconds = answer(url.path.strip("/"), page)
                raw = json.dumps({**body, "complete": "NextToken" not in body}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                for byte in raw:
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()
                    time.sleep(seconds / len(raw))

            def log_message(self, *_args):
                return None

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *_args: None
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()


def _assess(base):
    began = time.monotonic()
    report = _configured_cloud().assess(fetcher=RequestsFetcher(base))
    return _by_check(report), time.monotonic() - began


def test_a_source_that_drips_is_cut_off_at_the_deadline_and_reads_unknown(settings):
    settings.ASSURANCE_CONNECTOR_DEADLINE_SECONDS = 1
    with Source(lambda resource, page: (WHOLE["cloud"][resource], 4)) as source:
        findings, took = _assess(source.base)
    assert {f["status"] for f in findings.values()} == {STATUS_UNKNOWN}
    assert findings["cloud_storage_public"]["detail"] == (
        "the read stopped at its limit of time (1 seconds) before the first page was answered; no storage-bucket "
        "configuration was read for this account"
    )
    assert [resource for resource, _ in source.asked] == READS
    assert took < 4 * len(READS), f"the reads took {took:.1f} s"


def test_pages_that_each_come_in_time_are_one_fetch_with_one_deadline(settings):
    """Each page takes less than the deadline, and the three together take more."""
    settings.ASSURANCE_CONNECTOR_DEADLINE_SECONDS = 3

    def answer(resource, page):
        if resource != "storage":
            return WHOLE["cloud"][resource], 0
        return {**WHOLE["cloud"]["storage"], **({"NextToken": str(page + 1)} if page < 3 else {})}, 2

    with Source(answer) as source:
        findings, _ = _assess(source.base)
    assert findings["cloud_storage_public"]["status"] == STATUS_UNKNOWN, findings["cloud_storage_public"]["detail"]
    assert findings["cloud_storage_public"]["detail"] == (
        "only the first page was read: the read stopped at its limit of pages or of time (3 seconds), and the answer "
        "says there is more; no gap was seen on what was read"
    )
    assert [page for resource, page in source.asked if resource == "storage"] == [1, 2]


def test_a_read_that_ran_out_does_not_take_the_time_of_the_others(settings):
    settings.ASSURANCE_CONNECTOR_DEADLINE_SECONDS = 2
    with Source(lambda resource, page: (WHOLE["cloud"][resource], 8 if resource == READS[0] else 0)) as source:
        findings, _ = _assess(source.base)
    assert findings["cloud_public_exposure"]["status"] == STATUS_UNKNOWN
    assert {f["status"] for key, f in findings.items() if key != "cloud_public_exposure"} == {STATUS_PASS}


def test_a_name_that_never_resolves_is_inside_the_deadline(settings, monkeypatch):
    settings.ASSURANCE_CONNECTOR_DEADLINE_SECONDS = 0.2
    asked = []

    def hang(host, *_args, **_kwargs):
        asked.append(host)
        time.sleep(3)
        raise socket.gaierror("no such name")

    monkeypatch.setattr(socket, "getaddrinfo", hang)
    findings, took = _assess("http://source.invalid")
    assert asked and {f["status"] for f in findings.values()} == {STATUS_UNKNOWN}
    assert took < 3 * len(READS), f"the reads took {took:.1f} s"
    assert "limit of time (0.2 seconds)" in findings["cloud_drift"]["detail"]


def test_a_source_that_answers_in_time_is_read_as_before_and_nothing_outlives_it(settings):
    settings.ASSURANCE_CONNECTOR_DEADLINE_SECONDS = 30
    before = set(threading.enumerate())
    with Source(lambda resource, page: (WHOLE["cloud"][resource], 0)) as source:
        findings, _ = _assess(source.base)
    assert {f["status"] for f in findings.values()} == {STATUS_PASS}
    left = [t.name for t in threading.enumerate() if t not in before]
    assert not {"outbound-total-deadline", "assurance-transport"} & set(left), left


@pytest.mark.parametrize("deadline", [None, 7.0])
def test_the_limit_is_the_connectors_own_unless_one_is_given(settings, deadline):
    settings.ASSURANCE_CONNECTOR_DEADLINE_SECONDS = 12
    assert RequestsFetcher("https://source.invalid", deadline=deadline).deadline == (deadline or 12)
