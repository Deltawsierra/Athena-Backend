"""The core's own vectors (``tests/vectors/handover-v1.json``, copied from Mythos-Core as it stands
there), through this service's rows: what is kept, what is refused, and the state of a thread."""

import hashlib
import json
from datetime import datetime
from pathlib import Path

import pytest
from mythos_core import handover as ho
from mythos_core.outcome import canonical_bytes

from assurance.handovers import fetch, ours, threads
from assurance.handovers.gate import Asked
from assurance.handovers.models import Refusal, Row
from assurance.handovers.pairs import Pair
from assurance.handovers.results import Kept
from assurance.models import Deployment
from tests.the_other_side import payload_of, wire_form

pytestmark = pytest.mark.django_db

SAID = json.loads((Path(__file__).parent / "vectors" / "handover-v1.json").read_text(encoding="utf-8"))
HOST = "claims.northwind.example"


def _raw(name):
    return hashlib.sha256(SAID["phrases"][name].encode()).digest()


@pytest.fixture
def pair():
    public = {name: bytes.fromhex(key) for name, key in SAID["public"].items()}
    line = ho.Line(SAID["pair"], _raw("pair"), ho.CHECKING, public["checking"], public["trying"])
    return Pair(SAID["pair"], "", "claims helper", hosts=(HOST,), line=line, keyring=line.both)


@pytest.fixture
def deployment():
    return Deployment.objects.create(name="claims helper")


@pytest.mark.parametrize(
    "vector", [one for one in SAID["states"] if one["side"] == ho.CHECKING], ids=lambda one: one["why"])
def test_a_thread_out_of_the_rows_stands_as_the_core_says(pair, deployment, vector, monkeypatch):
    # The vectors' plan and finding stand in no record here: whether they are the ones that are here is
    # this service's own rule, and has tests of its own.
    monkeypatch.setattr(ours, "plan_differs", lambda *_: None)
    monkeypatch.setattr(ours, "last_seen", lambda *_: None)
    documents, number = SAID["documents"], None
    for one in vector["rows"]:
        if isinstance(one, str):
            envelope = wire_form(documents[one]["envelope"])
            number = payload_of(envelope)["handover"]
            more = {"envelope": canonical_bytes(envelope), "about": documents[one]["digest"]}
            what = Row.DOCUMENT
        else:
            what, about = one
            more = {"about": documents[about]["digest"] if about else ""}
            if what == ho.DRAFTED:
                more["draft"] = {"document": {"answers": "of nothing here"}, "chosen": {}}
        Row(what=what, deployment=deployment, pair=pair.number, handover=number or "", **more).save()
    results = {}
    for name in ("s-501", "s-517"):
        said = SAID["results"][name]
        signed = ho.SignedResult(**{**said, "at": datetime.fromisoformat(said["at"])})
        results[signed.digest] = Kept(signed, HOST)
    thread = threads.read(pair, deployment, number, Row.objects.all())
    found = threads.stand(thread, Asked(vector["stopped"]), results, datetime.fromisoformat(vector["now"])).state
    may = {"go_out": bool(found.may_go_out), "take_on": found.may_take_on, "answer": found.may_answer}
    assert (found.state, {one for one in may if may[one]}) == (vector["state"], set(vector["may"]))


def test_what_the_core_refuses_is_kept_as_a_code_and_a_digest_alone(pair, deployment):
    done = fetch.Fetched()
    for number, one in enumerate(SAID["refused"], 1):
        fetch._take_in(deployment, pair, number, wire_form(one["envelope"]), done)
    assert (done.taken, done.refused) == (0, len(SAID["refused"]))
    assert not Row.objects.exists()
    assert set(Refusal.objects.values_list("code", flat=True)) <= set(ho.REASONS)
    assert not {one.name for one in Refusal._meta.fields} & {"envelope", "answer", "body"}
