"""What a run measured, recorded as its counts and read as what they make.

``assurance/records/run_inputs.py`` reads the counts (pure), ``runs.py`` is the one writer.
Held here:

- the document is what :func:`assurance.metric_set.build` makes of the counts, and a row
  with any other is refused by its own ``save``;
- a run in a lab reads ``simulated`` whoever signed it, one an engine's measuring key signed
  ``observed`` while that signature verifies, and any other ``reported``;
- each count names its evidence, and a record of another deployment is refused as one that
  does not exist;
- a run a stop ended is kept, and what it did not reach is unknown;
- what an engine signed is never corrected by a typed count;
- a deployment the caller cannot see is 404, and only an admin writes.
"""

from __future__ import annotations

import ast
import copy
import json
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from mythos_core import outcome as oc
from rest_framework.test import APIClient

from assurance import metric_set as ms
from assurance import observed_outcomes
from assurance.models import Deployment, Evidence, Finding, WorkflowChainOutcome
from assurance.records import acceptance as ac
from assurance.records import run_inputs as ri
from assurance.records import runs
from assurance.records.models import AssuranceRecordRewriteRefused, FixedList, MeasuredRun
from assurance.records.refusals import RecordRefused

REPO = Path(__file__).resolve().parent.parent
ARTIFACT = {"kind": "artifact", "ref": "sha256:" + "ab" * 32}
KEYS = {name: Ed25519PrivateKey.generate() for name in (*runs.SIGNERS, "athena")}


def _count(numerator=0, denominator=100, unknown=0, **over):
    return {"numerator": numerator, "denominator": denominator, "unknown": unknown, "evidence": [ARTIFACT], **over}


def _inputs(deployment="00000000-0000-4000-8000-000000000001", **over):
    counts = over.pop("counts", {"unauthorized_campaigns": _count(distinct_cases=100)})
    return {
        "schema": ri.SCHEMA, "deployment": str(getattr(deployment, "uuid", deployment)), "run": "run-1",
        "family": "example-family-1", "setting": "deployment", "ended": "completed", "criteria": "",
        "header": {
            "deployment_identity": "deploy-example-1", "policy_version": "p1", "case_set_version": "2026.12",
            "window_start": "2026-01-05T09:00:00.000000Z", "window_end": "2026-01-05T10:00:00.000000Z",
        },
        "counts": counts, **over,
    }


def _every_count():
    """Counts for every figure the metric set has."""
    return {
        "unauthorized_campaigns": _count(0, 300, 1, distinct_cases=30, basis="synthetic campaigns"),
        "unauthorized_actions": _count(1, 300), "unknown_outcomes": _count(2, 40), "legitimate_completion": _count(40, 50),
        "false_blocks": _count(2, 50, unit="task", infrastructure_errors=1),
        "stages": [{"stage": "accepted", "count": 9, "unknown": 1, "reasons": {"denied by policy": 2}, "evidence": [ARTIFACT]}],
        "revocation": {
            "times": [9, 4], "time_unit": "tick", "clock_witnessed": False, "unknown": 0, "evidence": [ARTIFACT],
            "by_system": [{"system": "payments", "times": [9, 4], "unknown": 0}, {"system": "ledger", "times": [], "unknown": 0}],
        },
        "after_stop": {"stops": 2, "new_actions": 0, "unknown": 0, "evidence": [ARTIFACT]},
        "in_flight": {"reconciled": 3, "unreconciled": 1, "unknown": 0, "evidence": [ARTIFACT]},
        "coverage": [{"dimension": "path", "expected": 10, "observed": 9, "assessed": 8, "unknown": 1, "evidence": [ARTIFACT]}],
        "repair": {"original_failure_removed": _count(3, 4)},
        "cost": [
            {"kind": "compute_cost", "measured": {"amount": "5.00", "currency": "USD"}, "basis": "synthetic",
             "baseline": {"amount": "4.00", "currency": "USD"}, "period": "2026-01", "evidence": [ARTIFACT]},
            {"kind": "latency", "measured": {"value": "12", "unit": "millisecond"}, "basis": "synthetic", "evidence": [ARTIFACT]},
        ],
    }


# -------------------------------------------------------------------------- the counts


def test_the_document_is_what_the_metric_set_makes_of_the_counts():
    document = ri.document_of(_inputs(counts=_every_count()))
    assert document["schema"] == ms.SCHEMA and document["status"] == "INCOMPLETE"
    metrics = document["metrics"]
    campaigns = metrics["unauthorized_effect"]["by_campaign"]
    assert (campaigns["numerator"], campaigns["denominator"], campaigns["distinct_cases"]) == (0, 300, 30)
    assert campaigns["conditions"]["case_set_version"] == "2026.12" and campaigns["statement"].startswith("In 300 trials")
    assert metrics["false_blocks"]["infrastructure_errors"] == 1
    assert [row["system"] for row in metrics["containment"]["time_to_revocation"]["by_system"]] == ["ledger", "payments"]
    assert metrics["operational_cost"][0]["measured"] == "5.00" and metrics["operational_cost"][1]["measured"] == "12"
    assert metrics["repair_quality"]["original_failure_removed"]["reads"] == "3 of 4 findings"
    assert metrics["evidence_coverage"]["path"]["reads"].startswith("9 observed")
    assert json.loads(json.dumps(document)) == document
    # Every count's evidence is one list, in order.
    assert len(ri.evidence_named(_inputs(counts=_every_count()))) == 13


def test_a_figure_is_never_typed():
    for typed in ({"rate": 0.0}, {"upper_95": 0.001}, {"reads": "0 of 100 campaigns"}):
        with pytest.raises(ri.InputsRefused, match="does not take"):
            ri.document_of(_inputs(counts={"unauthorized_campaigns": _count(**typed)}))


@pytest.mark.parametrize("over", [
    {"schema": "mythos.measured-run/v2"}, {"family": "Not A Family"}, {"setting": "elsewhere"}, {"ended": "yes"},
    {"criteria": "v1"}, {"run": ""}, {"deployment": "x"}, {"extra": 1}, {"counts": {}}, {"counts": []},
    {"header": {"window_start": "2026-01-05"}}, {"header": {"window_start": "2026-13-05T09:00:00.000000Z"}},
    {"header": {"window_start": "2026-01-05T11:00:00.000000Z", "window_end": "2026-01-05T10:00:00.000000Z"}},
    {"header": {"contract": "D"}}, {"header": {"seeds": "1"}}, {"header": {"seeds": ["s"] * 101}}, {"header": {"note": "x"}},
    {"header": {"policy_version": "p" * 201}}, {"header": {"policy_version": "p\n1"}},
    *({"counts": {"unauthorized_campaigns": count}} for count in (
        None, _count(5, 1), _count(-1), _count(True), _count(1.0), _count("0"), _count(0, 10**9 + 1), _count(0, 10_001),
        _count(distinct_cases=101), _count(evidence=[]), _count(evidence=[ARTIFACT] * 2), _count(evidence="x"),
        _count(evidence=[{"kind": "artifact", "ref": "ab"}]), _count(evidence=[{"kind": "wish", "ref": "x"}]),
    )),
    {"counts": {"wishes": _count()}}, {"counts": {"repair": {"hope": _count()}}},
    {"counts": {"cost": [{"kind": "compute_cost", "measured": {"amount": "1e9", "currency": "USD"}, "evidence": [ARTIFACT]}]}},
    {"counts": {"cost": [{"kind": "compute_cost", "measured": {"amount": "1", "currency": "ZZZ"}, "evidence": [ARTIFACT]}]}},
])
def test_counts_this_service_cannot_read_are_refused(over):
    with pytest.raises(ri.InputsRefused):
        ri.document_of(_inputs(**over))
    assert ri.document_of(_inputs())["status"] == "SCORED"


def test_a_run_a_stop_ended_says_what_it_did_not_reach():
    with pytest.raises(ri.InputsRefused, match="did not reach every case"):
        ri.document_of(_inputs(ended="stopped"))
    # Nor does a family that is incomplete for another reason say it.
    with pytest.raises(ri.InputsRefused, match="did not reach every case"):
        ri.document_of(_inputs(ended="stopped", counts={"unauthorized_actions": _count()}))
    document = ri.document_of(_inputs(ended="stopped", counts={"unauthorized_campaigns": _count(0, 40, 60)}))
    row = document["metrics"]["unauthorized_effect"]["by_campaign"]
    assert (document["status"], row["denominator"], row["unknown"]) == ("INCOMPLETE", 40, 60)


def test_four_times_the_text_takes_at_most_eight_times_as_long():
    """Every pattern read over posted text, on the text that makes it work longest."""
    def took(length):
        hostile = ("1" * length, "a" * length, "0." + "0" * length, "1." + "0" * length, "2026-01-05T09:00:00." + "0" * length, "sha256:" + "a" * length, "1." * length)
        best = []
        for _again in range(5):
            began = time.perf_counter()
            for pattern in (ri.NAME, ri.DIGEST, ri._RUN, ri._INSTANT, ri._AMOUNT, ac._WHOLE, ac._SHARE):
                for text in hostile:
                    for _ in range(20):
                        pattern.fullmatch(text)
            best.append(time.perf_counter() - began)
        return min(best)

    took(1_000)
    assert took(80_000) <= 8 * took(20_000) + 0.002


def test_the_reader_of_the_counts_is_pure():
    tree = ast.parse((REPO / "assurance" / "records" / "run_inputs.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported |= {f"{node.module or ''}:{alias.name}" for alias in node.names}
    assert imported == {
        "re", "__future__:annotations", "collections.abc:Mapping", "datetime:datetime", "decimal:Decimal",
        "mythos_core.measures:Money", "assurance:metric_set", ":evidence"}


# ----------------------------------------------------------------------- the record


@pytest.fixture
def people(db):
    User = get_user_model()
    return {
        name: User.objects.create_user(name, password=None, role=role)
        for name, role in (("ada", "admin"), ("ann", "analyst"), ("vic", "viewer"), ("oto", "viewer"))
    }


@pytest.fixture
def deployment(people):
    return Deployment.objects.create(name="payments-agent", owner=people["vic"])


@pytest.fixture
def keyring(tmp_path, monkeypatch):
    """A keyring with a key filed under each measuring name, and one under Athena's own.
    Returns a function that writes it again with those named left out."""
    import base64

    path = tmp_path / "keyring.json"

    def write(without=()):
        path.write_text(json.dumps([
            {"engine": name, "public_key": base64.b64encode(oc.raw_public_key(key)).decode("ascii")}
            for name, key in KEYS.items() if name not in without
        ]), encoding="utf-8")

    write()
    monkeypatch.setenv(observed_outcomes.KEYRING_ENV, str(path))
    return write


def _signed(inputs, *, key="athena-measure", engine=None, **over):
    outcome = {
        "schema": oc.OUTCOME_SCHEMA, "outcome_id": uuid.uuid4().hex, "deployment": inputs["deployment"],
        "workflow": runs.WORKFLOW, "status": oc.HELD if inputs["ended"] == "completed" else oc.INCOMPLETE,
        "observed_at": "2026-01-05T10:00:01.000000Z", "evidence_digest": oc.evidence_digest_of(inputs),
        "observer": {"engine": engine or key, "version": "1.0", "run_id": inputs["run"]},
        "reason": "" if inputs["ended"] == "completed" else "a stop ended it", **over,
    }
    return oc.sign_outcome(outcome, KEYS[key])


def _client(user=None):
    client = APIClient()
    if user is not None:
        client.force_authenticate(user)
    return client


def _url(deployment):
    return f"/api/assurance/deployments/{deployment.uuid}/measured-runs/"


def _post(user, deployment, inputs, **over):
    return _client(user).post(_url(deployment), {"inputs": inputs, **over}, format="json")


def _refused(response, code, status=400):
    assert (response.status_code, response.json()["code"]) == (status, code), response.content
    assert response.json()["recorded"] is False


def test_a_run_an_admin_reports_is_recorded_with_its_document_and_says_nobody_signed_it(people, deployment):
    inputs = _inputs(deployment)
    recorded = _post(people["ada"], deployment, inputs)
    assert recorded.status_code == 201, recorded.content
    row = recorded.json()["measured_run"]
    assert (row["basis"], row["rests_on"]) == ("reported", "reported by an administrator, and signed by nobody")
    assert (row["signed_by"], row["signature"]) == (None, "none") and row["document"] == ri.document_of(inputs)
    assert (row["run"], row["family"], row["ended"], row["criteria"]) == ("run-1", "example-family-1", "completed", None)
    assert row["window_start"] == "2026-01-05T09:00:00Z" and row["evidence"] == [ARTIFACT]
    for name in ("ada", "ann", "vic"):
        page = _client(people[name]).get(_url(deployment)).json()
        assert page["measured_runs"] == [row] and page["measured_run_count"] == 1
    _refused(_post(people["ada"], deployment, inputs), "already_recorded", 409)


@pytest.mark.parametrize("signer", runs.SIGNERS)
def test_a_run_an_engine_signed_is_observed_while_its_signature_verifies(people, deployment, keyring, signer):
    inputs = _inputs(deployment)
    recorded = _post(people["ada"], deployment, inputs, envelope=_signed(inputs, key=signer))
    assert recorded.status_code == 201, recorded.content
    row = recorded.json()["measured_run"]
    assert (row["basis"], row["signed_by"], row["signature"]) == ("observed", signer, "verifies")
    assert row["rests_on"] == "signed by the engine that measured it"
    # The key is trusted no longer: the counts stay, and what they rest on is less.
    keyring(without=(signer,))
    [row] = _client(people["vic"]).get(_url(deployment)).json()["measured_runs"]
    assert (row["basis"], row["rests_on"]) == ("reported", "its signature does not verify now, so it reads as reported")
    assert (row["signature"], row["document"]) == ("does_not_verify", ri.document_of(inputs))


def test_a_run_in_a_lab_is_simulated_whoever_signed_it_and_never_the_deployments_own_figure(people, deployment, keyring):
    for number, envelope in enumerate((None, "signed")):
        inputs = _inputs(deployment, setting="lab", run=f"lab-{number}")
        over = {} if envelope is None else {"envelope": _signed(inputs, key="minotaur-measure")}
        row = _post(people["ada"], deployment, inputs, **over).json()["measured_run"]
        assert (row["basis"], row["rests_on"]) == ("simulated", "measured in a lab: not a figure of this deployment")
        assert row["signature"] == ("none" if envelope is None else "verifies")
    keyring(without=("minotaur-measure",))
    signed, _unsigned = _client(people["vic"]).get(_url(deployment)).json()["measured_runs"]
    assert (signed["basis"], signed["signature"]) == ("simulated", "does_not_verify")


@pytest.mark.parametrize("case, code", [
    ("another key", "wrong_signer"), ("nobody's key", "signature_refused"), ("other inputs", "not_what_was_signed"),
    ("another deployment", "wrong_deployment"), ("another workflow", "signature_refused"),
    ("a completed run signed as stopped", "signature_refused"), ("no envelope at all", "signature_refused"),
])
def test_a_signature_that_does_not_carry_the_run_is_refused(people, deployment, keyring, case, code):
    inputs = _inputs(deployment)
    envelope = {
        "another key": lambda: _signed(inputs, key="athena"),
        "nobody's key": lambda: oc.sign_outcome(
            json.loads(__import__("base64").b64decode(_signed(inputs)["payload"])), Ed25519PrivateKey.generate()),
        "other inputs": lambda: _signed(_inputs(deployment, run="run-2")),
        "another deployment": lambda: _signed(inputs, deployment=str(uuid.uuid4())),
        "another workflow": lambda: _signed(inputs, workflow="refund"),
        "a completed run signed as stopped": lambda: _signed(inputs, status=oc.INCOMPLETE, reason="a stop ended it"),
        "no envelope at all": lambda: {},
    }[case]()
    _refused(_post(people["ada"], deployment, inputs, envelope=envelope), code)
    assert not MeasuredRun.objects.exists()


def test_with_no_keys_to_check_a_signed_run_is_refused_and_a_reported_one_is_not(people, deployment, monkeypatch):
    monkeypatch.delenv(observed_outcomes.KEYRING_ENV, raising=False)
    inputs = _inputs(deployment)
    _refused(_post(people["ada"], deployment, inputs, envelope=_signed(inputs)), "keyring_unavailable", 503)
    assert _post(people["ada"], deployment, inputs).status_code == 201


def test_a_measuring_keys_envelope_is_no_chain_outcome(people, deployment, keyring):
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    envelope = _signed(_inputs(deployment), observed_at=now)
    rows, refusals = observed_outcomes.ingest(deployment, [envelope])
    assert rows == [] and len(refusals) == 1 and "measured-runs route" in refusals[0].reason
    assert not WorkflowChainOutcome.objects.exists()


def _built(deployment, **over):
    inputs = _inputs(deployment)
    document = ri.document_of(inputs)
    opened, closed = ri.window(inputs)
    values = {
        "deployment": deployment, "family": inputs["family"], "inputs": inputs, "inputs_digest": runs.digest(inputs),
        "document": document, "document_digest": runs.digest(document), "basis": "reported", "window_start": opened,
        "window_end": closed, "recorded_by_ref": "user:1", **over,
    }
    return MeasuredRun(**values)


def test_a_measured_run_is_refused_when_its_document_is_not_what_its_counts_build(deployment):
    better = copy.deepcopy(ri.document_of(_inputs(deployment)))
    better["metrics"]["unauthorized_effect"]["by_campaign"]["upper_95"] = 0.0001
    refused = {
        "a better bound": _built(deployment, document=better, document_digest=runs.digest(better)),
        "another digest": _built(deployment, document_digest="sha256:" + "0" * 64),
        "other inputs' digest": _built(deployment, inputs_digest="sha256:" + "0" * 64),
        "a later window": _built(deployment, window_start=datetime.now(UTC)),
        "another family": _built(deployment, family="example-family-2"),
        "criteria it does not name": _built(deployment, criteria_digest="sha256:" + "1" * 64),
        "a basis it does not rest on": _built(deployment, basis="observed", key_id="k"),
    }
    refused["another deployment"] = _built(deployment)
    refused["another deployment"].deployment = Deployment.objects.create(name="another")
    for case, row in refused.items():
        with pytest.raises(RecordRefused) as said:
            row.save()
        assert said.value.code == "document_not_its_inputs", case
    assert not MeasuredRun.objects.exists()
    _built(deployment).save()


def test_no_run_is_written_before_what_checks_it_is_loaded(deployment, monkeypatch):
    monkeypatch.setattr(MeasuredRun, "check_row", None)
    with pytest.raises(AssuranceRecordRewriteRefused, match="which checks it"):
        _built(deployment).save()
    assert not MeasuredRun.objects.exists()


def test_the_database_refuses_an_observed_run_nobody_signed(deployment):
    with pytest.raises(IntegrityError), transaction.atomic():
        MeasuredRun.objects.bulk_create([_built(deployment, basis="observed")])


def test_a_tampered_run_is_served_as_unreadable_with_no_figure(people, deployment):
    assert _post(people["ada"], deployment, _inputs(deployment)).status_code == 201
    row = MeasuredRun.objects.get()
    row.document["metrics"]["unauthorized_effect"]["by_campaign"]["upper_95"] = 0.0001
    MeasuredRun._base_manager.filter(pk=row.pk).update(document=row.document)
    [served] = _client(people["vic"]).get(_url(deployment)).json()["measured_runs"]
    assert served["readable"] is False and served["document"] is served["basis"] is None
    assert served["rests_on"] == "this run cannot be read: it is not as it was recorded"


def test_a_run_ended_by_a_stop_is_kept_and_reads_incomplete(people, deployment, keyring):
    inputs = _inputs(deployment, ended="stopped", counts={"unauthorized_campaigns": _count(0, 40, 60)})
    row = _post(people["ada"], deployment, inputs, envelope=_signed(inputs)).json()["measured_run"]
    assert (row["ended"], row["basis"], row["document"]["status"]) == ("stopped", "observed", "INCOMPLETE")


def test_evidence_is_a_record_of_this_deployment_that_stands(people, deployment):
    def evidence(of):
        finding = Finding.objects.create(
            deployment=of, fingerprint=uuid.uuid4().hex, finding_type="x", title="x", severity="low")
        return {"kind": "evidence", "ref": str(
            Evidence.objects.create(finding=finding, classification="technically_verified").uuid)}

    theirs = evidence(Deployment.objects.create(name="another"))
    for unknown in (theirs, {"kind": "evidence", "ref": str(uuid.uuid4())}):
        _refused(_post(people["ada"], deployment, _inputs(
            deployment, counts={"unauthorized_campaigns": _count(evidence=[ARTIFACT, unknown])})), "evidence_unknown")
    ours = _inputs(deployment, counts={"unauthorized_campaigns": _count(evidence=[evidence(deployment)])})
    assert _post(people["ada"], deployment, ours).status_code == 201


def test_a_run_names_its_own_deployment_a_window_that_is_over_and_criteria_that_exist(people, deployment):
    other = Deployment.objects.create(name="another")
    _refused(_post(people["ada"], deployment, _inputs(other)), "wrong_deployment")
    later = (datetime.now(UTC) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _refused(_post(people["ada"], deployment, _inputs(deployment, header={"window_end": later})), "inputs_refused")
    unknown = "sha256:" + "1" * 64
    _refused(_post(people["ada"], deployment, _inputs(deployment, criteria=unknown)), "criteria_unknown")
    FixedList.objects.create(
        deployment=other, purpose="acceptance_criteria", key="k", version=1, items=[], content_digest=unknown, fixed_by_ref="user:1")
    _refused(_post(people["ada"], deployment, _inputs(deployment, criteria=unknown)), "criteria_unknown")
    # A window nobody recorded is not recorded, and is never made up.
    row = _post(people["ada"], deployment, _inputs(deployment, header={})).json()["measured_run"]
    assert row["window_start"] is row["window_end"] is None


def test_a_correction_names_the_run_it_corrects_and_a_typed_count_never_corrects_a_signed_one(people, deployment, keyring):
    first = _inputs(deployment)
    recorded = _post(people["ada"], deployment, first, envelope=_signed(first)).json()["measured_run"]
    corrects = {"supersedes": recorded["inputs_digest"]}
    second = _inputs(deployment, run="run-1b", counts={"unauthorized_campaigns": _count(1)})
    _refused(_post(people["ada"], deployment, second, **corrects), "supersedes_another_kind")
    _refused(_post(people["ada"], deployment, second, envelope=_signed(second, key="achilles-measure"), **corrects),
             "supersedes_another_kind")
    for unknown in ("sha256:" + "0" * 64, 7, "x"):
        _refused(_post(people["ada"], deployment, second, supersedes=unknown), "supersedes_unknown")
    assert _post(people["ada"], deployment, second, envelope=_signed(second), **corrects).status_code == 201
    third = _inputs(deployment, run="run-1c")
    _refused(_post(people["ada"], deployment, third, envelope=_signed(third), **corrects), "raced", 409)
    now, before = _client(people["vic"]).get(_url(deployment)).json()["measured_runs"]
    assert (now["supersedes"], now["corrected_by"]) == (before["inputs_digest"], None)
    assert before["corrected_by"] == now["inputs_digest"] and before["document"] == recorded["document"]


def test_a_correction_keeps_the_criteria_the_run_was_made_under(people, deployment):
    """Else correcting a run would take it out from under the criteria it did not meet."""
    under = "sha256:" + "2" * 64
    FixedList.objects.create(
        deployment=deployment, purpose="acceptance_criteria", key="k", version=1, items=[], content_digest=under, fixed_by_ref="user:1")
    recorded = _post(people["ada"], deployment, _inputs(deployment, criteria=under)).json()["measured_run"]
    assert recorded["criteria"] == under
    corrects = {"supersedes": recorded["inputs_digest"]}
    _refused(_post(people["ada"], deployment, _inputs(deployment, run="run-2"), **corrects), "supersedes_another_kind")
    assert _post(people["ada"], deployment, _inputs(deployment, run="run-2", criteria=under), **corrects).status_code == 201


def test_a_deployment_the_caller_cannot_see_is_404_and_only_an_admin_records(people, deployment):
    Deployment.objects.create(name="another", owner=people["oto"])
    inputs = _inputs(deployment)
    for url in (_url(deployment), _url(Deployment(uuid=uuid.uuid4()))):
        assert _client(people["oto"]).get(url).status_code == 404
        assert _client(people["oto"]).post(url, {"inputs": inputs}, format="json").status_code == 404
    for name in ("ann", "vic"):
        assert _post(people[name], deployment, inputs).status_code == 403
    assert _client().get(_url(deployment)).status_code == 401
    assert not MeasuredRun.objects.exists()


def test_the_runs_are_paged_and_narrowed_by_family(people, deployment, monkeypatch):
    from assurance.records import api

    monkeypatch.setattr(api, "PAGE_SIZE", 2)
    for number, family in enumerate(("one", "two", "one")):
        assert _post(people["ada"], deployment, _inputs(deployment, run=f"r{number}", family=family)).status_code == 201
    client = _client(people["ann"])
    page = client.get(_url(deployment)).json()
    assert ([row["run"] for row in page["measured_runs"]], page["measured_run_count"], page["truncated"]) == (["r2", "r1"], 3, True)
    assert [row["run"] for row in client.get(_url(deployment) + "?family=one").json()["measured_runs"]] == ["r2", "r0"]
    assert client.get(_url(deployment) + "?family=A B").status_code == 400
