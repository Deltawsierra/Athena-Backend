"""A deployment's claim line that rests on an assurance claim stands only while that claim
does (``claimsfile.resolvers``; docs/claims-file/record.md, sections 2 and 5).

``assurance-claim:<uuid>`` is found when the claim version it names is the current one,
reads ``verified`` and has a ``current`` footing, by the assurance app's own reading. It is
asked when a version is recorded, and again every time a deployment's file is read: a line
whose claim fell reads ``evidence_no_longer_stands``, and only that line is refused.
"""

from __future__ import annotations

import threading
import time
from datetime import timedelta

import pytest
from django.db import connection, transaction
from django.utils import timezone
from mythos_core import claims_file as cf
from rest_framework.test import APIClient

import claimsfile
from assurance import claim_footing
from assurance.change import EVIDENCE_TTL_DAYS
from assurance.models import AssuranceClaim
from claimsfile import recording, resolvers
from tests import claims_files as given
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import (
    _claim,
    _correct,
    _deployment,
    _model,
    _move,
    _take_down,
)
from tests.test_a_hung_recompute_never_holds_a_take_down import LANDS_WITHIN, _warm
from tests.test_no_control_holds_back_a_stop import STOP_LATENCY_BOUND

Status = AssuranceClaim.ClaimStatus
RESTS = "This site keeps each log line for ninety days."
APART = "This site runs in two zones."


@pytest.fixture(autouse=True)
def keys(settings):
    settings.CLAIMS_FILE_KEYRING = given.published()


def _verified(dep, n=1):
    """A verified claim, bound to the route the deployment serves."""
    claim = _claim(dep, n, Status.VERIFIED)
    claim_footing.record_footing(claim)
    return claim


def _site():
    dep = _deployment()
    asset = _model(dep)
    return dep, asset, _verified(dep)


def _file(dep, *claims, product=None, **fields):
    """The deployment's file: one line that rests on ``claims``, and one that does not."""
    return given.for_deployment(dep.uuid, product or given.file()) | {
        "lines": [
            given.line("site.retention", RESTS, scope="deployment", evidence=given.claim_ids(*claims), **fields),
            given.line("site.zones", APART, scope="deployment", **{k: v for k, v in fields.items() if k != "evidence"}),
        ]
    }


def _answer(dep, claim):
    """What the resolver says of ``claim`` for a file of ``dep``."""
    file = cf.parse(cf.canonical(_file(dep, claim)))
    resolver = resolvers.assurance_claim_resolver(file)
    found = resolver.resolve("assurance-claim", given.CLAIM.format(claim.uuid), line=file.lines[0], previous_digest=None)
    return found.answer


def _codes(dep, **kwargs):
    """Each line's sentence, checked against the deployment's file as it reads now."""
    reading = claimsfile.read(f"deployment:{dep.uuid}")
    codes = {}
    for name, text in (("site.retention", RESTS), ("site.zones", APART)):
        said = [cf.Sentence(text, (cf.Citation(name, "built"),))]
        report = cf.check(said, reading, surface="report", subject=f"deployment:{dep.uuid}")
        codes[name] = [finding.code for finding in report.refusals]
    return reading, codes


def _at_built(dep, claim):
    """The deployment's file on record with both lines at ``built``."""
    product = given.file()
    given.put_on_record(product, dep.owner)
    document = _file(dep, claim, product=product, level="built")
    change = {"kind": "change", "id": given.CHANGE}
    document["lines"][0]["evidence"].insert(1, change)
    document["lines"][1]["evidence"] = [change, {"kind": "plan", "id": given.PLAN}]
    given.put_on_record(document, dep.owner, deployment=dep)


# ------------------------------------------------------------- what the resolver says


@pytest.mark.django_db
def test_a_verified_claim_with_a_current_footing_is_found():
    dep, _asset, claim = _site()
    assert _answer(dep, claim) == cf.FOUND


@pytest.mark.django_db
@pytest.mark.parametrize("status", [each for each in Status if each != Status.VERIFIED])
def test_a_claim_that_does_not_read_verified_is_not_found(status):
    dep, _asset, claim = _site()
    AssuranceClaim.objects.filter(pk=claim.pk).update(status=status)
    assert _answer(dep, claim) == cf.NOT_FOUND


def _route_moved(dep, asset, claim):
    _move(asset, adapter="lora-b")


def _narrowed(dep, asset, claim):
    _model(dep, "fallback")


def _corrected(dep, asset, claim):
    _correct(claim, 9)


def _window_closed(dep, asset, claim):
    AssuranceClaim.objects.filter(pk=claim.pk).update(effective_to=timezone.now())


def _evidence_expired(dep, asset, claim):
    long_ago = timezone.now() - timedelta(days=EVIDENCE_TTL_DAYS + 1)
    AssuranceClaim.objects.filter(pk=claim.pk).update(first_seen=long_ago, last_seen=long_ago)


def _gone(dep, asset, claim):
    AssuranceClaim.objects.filter(pk=claim.pk).delete()


@pytest.mark.django_db
@pytest.mark.parametrize("fall", [_route_moved, _narrowed, _corrected, _window_closed, _evidence_expired, _gone])
def test_a_verified_claim_that_no_longer_reads_current_is_not_found(fall):
    dep, asset, claim = _site()
    fall(dep, asset, claim)
    assert _answer(dep, claim) == cf.NOT_FOUND


@pytest.mark.django_db
def test_another_deployments_claim_is_not_found():
    dep, _asset, _claim_here = _site()
    _other, _other_asset, elsewhere = _site()
    assert _answer(dep, elsewhere) == cf.NOT_FOUND


@pytest.mark.django_db
def test_a_reading_that_raises_cannot_tell_and_leaves_the_callers_transaction_usable(monkeypatch):
    dep, _asset, claim = _site()

    def broken_statement(deployment):
        with connection.cursor() as cursor:
            cursor.execute("SELECT nothing FROM no_such_table")

    for fault in (broken_statement, lambda deployment: 1 / 0):
        with monkeypatch.context() as patched, transaction.atomic():
            patched.setattr(claim_footing, "standings_of", fault)
            assert _answer(dep, claim) == cf.CANNOT_TELL
            assert AssuranceClaim.objects.filter(pk=claim.pk).exists()


@pytest.mark.django_db
def test_an_id_of_another_kind_cannot_be_told():
    dep, _asset, claim = _site()
    file = cf.parse(cf.canonical(_file(dep, claim)))
    answer = resolvers.assurance_claim_resolver(file).resolve("test", given.TEST, line=file.lines[0], previous_digest=None)
    assert answer.answer == cf.CANNOT_TELL


@pytest.mark.django_db
def test_a_file_that_names_no_assurance_claim_costs_no_query(django_assert_num_queries):
    dep, _asset, _claim_here = _site()
    file = cf.parse(cf.canonical(_file(dep)))
    with django_assert_num_queries(0):
        resolvers.assurance_claim_resolver(file)


# ------------------------------------------------------------------ at the write


@pytest.mark.django_db
def test_a_version_that_rests_on_a_claim_is_recorded_only_while_the_claim_stands(monkeypatch):
    dep, asset, claim = _site()
    product = given.file()
    recording.record("product", given.signed(product), by=dep.owner)
    raw = given.signed(_file(dep, claim, product=product))

    def refused():
        with pytest.raises(recording.ClaimsFileRefused) as caught:
            recording.record(None, raw, by=dep.owner)
        assert recording.head_of(f"deployment:{dep.uuid}") is None
        return caught.value.code

    with monkeypatch.context() as patched:
        patched.setattr(claim_footing, "standings_of", lambda deployment: 1 / 0)
        assert refused() == "evidence_unverifiable"
    _move(asset, adapter="lora-b")
    assert refused() == "evidence_unresolved"
    _move(asset, adapter="lora-a")
    assert recording.record(None, raw, by=dep.owner).version == 1


# ------------------------------------------------------------------- at the read


@pytest.mark.django_db
def test_a_line_resting_on_a_claim_now_contradicted_reads_evidence_no_longer_stands():
    dep, _asset, claim = _site()
    _at_built(dep, claim)
    reading, codes = _codes(dep)
    assert (reading.state, tuple(reading.fallen)) == ("current", ())
    assert codes == {"site.retention": [], "site.zones": []}

    answer, _sqls = _take_down(dep, claim, Status.CONTRADICTED)
    assert answer.status_code == 200, answer.content
    reading, codes = _codes(dep)
    assert (reading.state, tuple(reading.fallen)) == ("current", ("site.retention",))
    # The other line of the same file still stands.
    assert codes == {"site.retention": ["evidence_no_longer_stands"], "site.zones": []}


@pytest.mark.django_db
def test_a_line_whose_claim_cannot_be_read_is_never_read_as_standing(monkeypatch):
    dep, _asset, claim = _site()
    _at_built(dep, claim)
    monkeypatch.setattr(claim_footing, "standings_of", lambda deployment: 1 / 0)
    reading, codes = _codes(dep)
    assert reading.state == "current"
    assert codes == {"site.retention": ["evidence_no_longer_stands"], "site.zones": []}


@pytest.mark.django_db
def test_a_line_resting_on_two_claims_falls_with_either():
    dep, _asset, claim = _site()
    second = _verified(dep, 2)
    product = given.file()
    given.put_on_record(product, dep.owner)
    given.put_on_record(_file(dep, claim, second, product=product), dep.owner, deployment=dep)
    assert tuple(claimsfile.read(f"deployment:{dep.uuid}").fallen) == ()
    AssuranceClaim.objects.filter(pk=second.pk).update(status=Status.REVOKED)
    assert tuple(claimsfile.read(f"deployment:{dep.uuid}").fallen) == ("site.retention",)


@pytest.mark.django_db
def test_the_route_names_the_lines_whose_evidence_no_longer_stands():
    dep, _asset, claim = _site()
    _at_built(dep, claim)
    client = APIClient()
    client.force_authenticate(user=dep.owner)
    url = f"/api/claims-files/deployment:{dep.uuid}/current"
    assert client.get(url).json()["evidence_no_longer_stands"] == []
    AssuranceClaim.objects.filter(pk=claim.pk).update(status=Status.REVOKED)
    served = client.get(url).json()
    assert (served["state"], served["evidence_no_longer_stands"]) == ("current", ["site.retention"])


# ------------------------------------------------------------- the stop (SAFETY RULE)


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("stop", [Status.REVOKED, Status.CONTRADICTED])
def test_a_take_down_made_while_the_resolver_is_reading_lands_within_the_stop_bound(monkeypatch, stop):
    """The read is held between its statements, for as long as the take-down takes. It then
    ends on what the take-down left: a claim that fell during it is not found."""
    dep, _asset, claim = _site()
    _warm(dep, claim)
    reading, released = threading.Event(), threading.Event()
    real, said = claim_footing.standings_from, {}

    def held(*args, **kwargs):
        reading.set()
        released.wait(LANDS_WITHIN)
        return real(*args, **kwargs)

    def resolve():
        try:
            said["answer"] = _answer(dep, claim)
        finally:
            connection.close()

    monkeypatch.setattr(claim_footing, "standings_from", held)
    reader = threading.Thread(target=resolve, daemon=True)
    reader.start()
    try:
        assert reading.wait(LANDS_WITHIN), "the resolver never read"
        began = time.monotonic()
        answer, _sqls = _take_down(dep, claim, stop)
        took = time.monotonic() - began
        still_reading = reader.is_alive() and not released.is_set()
    finally:
        released.set()
        reader.join(LANDS_WITHIN)
    assert answer.status_code == 200, answer.content
    assert still_reading
    assert took < STOP_LATENCY_BOUND, took
    assert AssuranceClaim.objects.get(pk=claim.pk).status == stop
    assert said == {"answer": cf.NOT_FOUND}


@pytest.mark.django_db
def test_the_resolver_writes_nothing_and_locks_nothing():
    from django.test.utils import CaptureQueriesContext

    dep, _asset, claim = _site()
    with CaptureQueriesContext(connection) as queries:
        assert _answer(dep, claim) == cf.FOUND
    # Inside a caller's transaction it reads in a savepoint, and nothing else is asked.
    verbs = {q["sql"].split()[0].upper() for q in queries}
    assert verbs == {"SELECT", "SAVEPOINT", "RELEASE"}
    assert not [q for q in queries if "FOR UPDATE" in q["sql"].upper()]
