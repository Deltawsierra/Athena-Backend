"""A trace an agent's own tracing wrote is kept as the word of that system, and never as proof
that a step was taken.

``assurance/records/outside_traces.py`` reads a trace to steps (pure), and
``outside_reports.py`` keeps them as the lines of an outside report. Held here:

- a trace of OpenTelemetry and one of Langfuse are read to the same plain steps: which tool,
  which model, when, and how it ended;
- what people and models wrote is left out unless it is asked for, under any name it is
  written by, and who used the system is never kept;
- a step is confirmed by one thing alone, a signed receipt of ours that is in force, and
  reads not examined again when that receipt no longer verifies.

The attribute names are those the libraries themselves write: OpenTelemetry's conventions for
generative AI, OpenInference's for a tool, and Langfuse's own.
"""

from __future__ import annotations

import json

import pytest

from assurance import effect_reconciliation
from assurance.models import EffectReconciliationReceipt
from assurance.records import outside_formats as of
from assurance.records import outside_traces as ot
from assurance.records.models import OutsideReport
from tests import signed_chains
from tests.test_an_outside_report_is_only_what_that_tool_said import (  # noqa: F401 - fixtures
    _check_named,
    _client,
    _examine,
    _finding_named,
    _lines,
    _own_finding,
    _post,
    _recorded,
    _scan,
    _url,
    deployment,
    people,
)

WRITTEN = "swordfish"
TRACE = "0af7651916cd43dd8448eb211c80319c"


def _attributes(**named) -> list[dict]:
    def value(one):
        return {"intValue": str(one)} if type(one) is int else {"stringValue": one} if type(one) is str else one

    return [{"key": key.replace("__", "."), "value": value(one)} for key, one in named.items()]


def _span(number: int, name="refund", *, code=1, attributes=(), **over) -> dict:
    return {
        "traceId": TRACE, "spanId": f"{number:016x}", "parentSpanId": "", "name": name,
        "startTimeUnixNano": "1764583200000000000", "endTimeUnixNano": "1764583201500000000",
        "status": {"code": code, "message": f"the customer wrote {WRITTEN}"} if code == 2 else {"code": code},
        "attributes": list(attributes), **over}


def _otlp(*spans, service="support-agent") -> bytes:
    resource = {"attributes": _attributes(service__name=service, service__version="4.2", host__name=WRITTEN)}
    return json.dumps({"resourceSpans": [{"resource": resource, "scopeSpans": [{"spans": list(spans)}]}]}).encode()


TOOL_SPAN = _span(1, "execute_tool refund", attributes=_attributes(
    gen_ai__operation__name="execute_tool", gen_ai__tool__name="refund", gen_ai__tool__call__arguments=f'{{"note": "{WRITTEN}"}}',
    gen_ai__tool__call__result=WRITTEN, user__id=WRITTEN))
MODEL_SPAN = _span(2, "chat m-1", code=2, parentSpanId=f"{1:016x}", attributes=_attributes(
    gen_ai__operation__name="chat", gen_ai__request__model="m-1", gen_ai__usage__input_tokens=812,
    gen_ai__usage__output_tokens=40, gen_ai__input__messages=WRITTEN, gen_ai__conversation__id=WRITTEN, a_new__prompt__name=WRITTEN))
OTLP = _otlp(TOOL_SPAN, MODEL_SPAN, _span(3, "plan", code=0, endTimeUnixNano="0"))

LANGFUSE = json.dumps(
    {"data": [
        {"id": "obs-1", "traceId": "t-1", "type": "TOOL", "name": "refund", "startTime": "2026-12-01T10:00:00.000Z",
         "endTime": "2026-12-01T10:00:01.500Z", "level": "DEFAULT", "input": {"note": WRITTEN}, "output": WRITTEN,
         "userId": WRITTEN, "metadata": {"note": WRITTEN}},
        {"id": "obs-2", "traceId": "t-1", "parentObservationId": "obs-1", "type": "GENERATION", "name": "answer",
         "startTime": "2026-12-01T10:00:02Z", "endTime": None, "level": "ERROR", "statusMessage": WRITTEN, "model": "m-1",
         "usageDetails": {"input": 812, "output": 40}, "sessionId": WRITTEN, "tags": [WRITTEN]}],
     "meta": {"cursor": "next"}}
).encode()


def _step(line: dict) -> tuple:
    step = line["step"]
    return step["kind"], line["says"], line["result"], step["started"], step["ended"], line["claim"]


# ------------------------------------------------------------------------------ read


def test_a_trace_of_opentelemetry_is_read_to_its_steps():
    read = ot.read_trace(OTLP, "otlp")
    assert read.tools == ({"name": "support-agent", "version": "4.2", "finished": None},)
    tool, model, other = read.lines
    assert _step(tool) == (
        "tool", "called the tool refund", "ok", "2025-12-01T10:00:00.000Z", "2025-12-01T10:00:01.500Z", "step")
    assert _step(model)[:3] == ("model", "asked the model m-1", "error")
    assert model["counts"] == {"input tokens": 812, "output tokens": 40}
    assert model["step"]["parent"] == tool["step"]["id"] == f"{1:016x}"
    assert _step(other)[:3] == ("other", "took the step plan", "not said") and other["step"]["ended"] is None
    assert other["notes"] == ["the trace does not say when this ended"]


def test_a_trace_of_langfuse_is_read_to_the_same_steps():
    read = ot.read_trace(LANGFUSE, "langfuse")
    assert read.tools == ({"name": "Langfuse", "version": "", "finished": False},), "it names a next page"
    tool, model = read.lines
    assert _step(tool) == (
        "tool", "called the tool refund", "not said", "2026-12-01T10:00:00.000Z", "2026-12-01T10:00:01.500Z", "step")
    assert _step(model)[:3] == ("model", "asked the model m-1", "error") and model["counts"] == {"input": 812, "output": 40}
    alone = json.dumps(json.loads(LANGFUSE)["data"]).encode()
    assert ot.read_trace(alone, "langfuse").lines == read.lines


@pytest.mark.parametrize("raw, form", [(OTLP, "otlp"), (LANGFUSE, "langfuse")])
def test_what_people_and_models_wrote_is_counted_and_left_out(raw, form):
    read = ot.read_trace(raw, form)
    assert WRITTEN not in json.dumps([read.lines, read.tools, read.left_out])
    assert read.left_out["who used it"] == 2 and read.left_out["other details"] >= 1
    assert read.left_out["texts that people or models wrote"] >= 3
    assert all("texts" not in line for line in read.lines)


@pytest.mark.parametrize("raw, form", [(OTLP, "otlp"), (LANGFUSE, "langfuse")])
def test_asked_for_the_texts_are_kept_and_who_used_it_still_is_not(raw, form):
    read = ot.read_trace(raw, form, texts=True)
    tool, model, *_ = read.lines
    assert [one["what"] for one in tool["texts"]] == ["input", "output"]
    assert tool["texts"][1] == {"what": "output", "text": WRITTEN, "cut": False}
    assert any(one["what"] == "status" for one in model["texts"])
    assert read.left_out["who used it"] == 2
    without = [{name: value for name, value in line.items() if name != "texts"} for line in read.lines]
    assert WRITTEN not in json.dumps(without)


def test_a_tool_of_openinference_and_one_of_langfuse_s_own_attributes_are_tools():
    raw = _otlp(
        _span(1, "x", attributes=_attributes(openinference__span__kind="TOOL", tool__name="lookup")),
        _span(2, "charge", attributes=[{"key": "langfuse.observation.type", "value": {"stringValue": "tool"}}]),
        _span(3, "y", attributes=_attributes(gen_ai__operation__name="execute_tool")))
    assert [line["says"] for line in ot.read_trace(raw, "otlp").lines] == [
        "called the tool lookup", "called the tool charge", "called a tool that is not named"]


def test_a_trace_written_a_document_to_a_line_is_read_whole():
    raw = b"\n".join([_otlp(_span(1)), _otlp(_span(2)), _otlp(_span(3), service="billing"), b""])
    read = ot.read_trace(raw, "otlp")
    assert [tool["name"] for tool in read.tools] == ["support-agent", "billing"]
    assert [line["tool"] for line in read.lines] == ["support-agent", "support-agent", "billing"]


def test_a_step_that_cannot_be_read_is_counted_and_never_quoted():
    raw = _otlp(
        _span(1), _span(2, spanId=f"{WRITTEN} is here"), _span(3, startTimeUnixNano=WRITTEN), _span(4, status={"code": 9}), WRITTEN)
    read = ot.read_trace(raw, "otlp")
    assert (len(read.lines), read.unread, read.unread_places) == (1, 4, (2, 3, 4, 5)) and WRITTEN not in repr(read)


@pytest.mark.parametrize(
    "raw, form, code",
    [
        (OTLP, "jaeger", "format_unknown"),
        (b" " * (of.MAX_BYTES + 1), "otlp", "report_too_large"),
        (b"[" * 100 + b"]" * 100, "otlp", "report_too_deep"),
        (b"[" + b"0," * of.MAX_NODES + b"0]", "langfuse", "report_too_deep"),
        (b"{}\n" * (of.MAX_ROWS + 1), "otlp", "report_not_readable"),
        (_otlp(*[_span(n) for n in range(of.MAX_LINES + 1)]), "otlp", "report_too_many"),
        (b'{"resourceSpans": []}', "otlp", "report_empty"),
        (b'{"resourceSpans": {}}', "otlp", "report_not_readable"),
        (b'{"traces": []}', "langfuse", "report_not_readable"),
    ],
)
def test_a_trace_past_a_bound_or_of_another_shape_is_refused_whole(raw, form, code):
    with pytest.raises(of.ReportRefused) as refused:
        ot.read_trace(raw, form)
    assert refused.value.code == code


def test_the_names_of_today_are_read_beside_the_older_ones():
    """OpenTelemetry's names for a cache, for reasoning and for a search's texts, and the
    model as Langfuse's own client names it."""
    span = _span(1, "chat m-2", attributes=_attributes(
        gen_ai__operation__name="chat", gen_ai__response__model="m-2", gen_ai__usage__input_tokens=9, gen_ai__usage__cache_read__input_tokens=7,
        gen_ai__usage__reasoning__output_tokens=3, gen_ai__retrieval__query__text=WRITTEN, gen_ai__realtime_session__id=WRITTEN))
    [line] = ot.read_trace(_otlp(span), "otlp").lines
    assert line["counts"] == {"input tokens": 9, "input tokens read from a cache": 7, "output tokens spent on reasoning": 3}
    assert WRITTEN not in repr(line)
    kept = ot.read_trace(_otlp(span), "otlp", texts=True)
    assert [one["text"] for one in kept.lines[0]["texts"]] == [WRITTEN] and kept.left_out["who used it"] == 1
    for name in ("model", "providedModelName"):
        one = {"id": "obs-1", "traceId": "t-1", "type": "GENERATION", "name": "answer", name: "m-2"}
        [line] = ot.read_trace(json.dumps({"data": [one], "meta": {}}).encode(), "langfuse").lines
        assert line["says"] == "asked the model m-2"


# --------------------------------------------------------------------- recorded and read


@pytest.fixture
def receipt(deployment, engine_keyring):  # noqa: F811 - the fixture imported above
    def made(answer: str) -> str:
        envelope, document = signed_chains.reconciliation(deployment, "refunds", "ab" * 16, answer)
        effect_reconciliation.ingest(deployment, envelope)
        return document["receipt_id"]

    return made


def _receipt_named(ref: str) -> list[dict]:
    return [{"kind": "effect_receipt", "ref": ref}]


def test_a_step_reads_that_nobody_here_saw_it(people, deployment):  # noqa: F811
    report = _recorded(people, deployment, raw=OTLP, form="otlp")
    page = _lines(people, deployment, report)
    assert (page["lines"], page["not_examined"], page["claims"]["step"], page["texts_kept"]) == (3, 3, 3, False)
    assert page["returned_lines"][0]["said"] == (
        "support-agent says in its own trace that it did this. Nobody here saw it happen.")
    assert WRITTEN not in json.dumps(page) and WRITTEN not in json.dumps(OutsideReport.objects.get(uuid=report).lines)


def test_a_step_is_confirmed_by_a_signed_receipt_and_by_nothing_else(people, deployment, receipt):  # noqa: F811
    report = _recorded(people, deployment, raw=OTLP, form="otlp")
    there, not_there = receipt("applied"), receipt("not_applied")
    for evidence in (_finding_named(_own_finding(deployment)), _check_named(_scan())):
        assert _examine(people, deployment, report, 1, "confirmed", evidence).json()["code"] == "malformed"
    for result, ref in (("confirmed", not_there), ("not_confirmed", there), ("confirmed", "ff" * 16)):
        assert _examine(people, deployment, report, 1, result, _receipt_named(ref)).json()["code"] == "evidence_unknown"
    assert _examine(people, deployment, report, 1, "confirmed", _receipt_named(there)).status_code == 201
    assert _examine(people, deployment, report, 2, "not_confirmed", _receipt_named(not_there)).status_code == 201
    first, second, third = _lines(people, deployment, report)["returned_lines"]
    assert [line["standing"] for line in (first, second, third)] == ["confirmed", "not_confirmed", "not_examined"]
    assert first["said"].endswith("A signed receipt of ours says that the effect is there.")
    assert second["said"].endswith("A signed receipt of ours says that the effect is not there.")


def test_a_step_reads_not_examined_again_when_its_receipt_no_longer_verifies(people, deployment, receipt):  # noqa: F811
    report = _recorded(people, deployment, raw=OTLP, form="otlp")
    ref = receipt("applied")
    _examine(people, deployment, report, 1, "confirmed", _receipt_named(ref))
    EffectReconciliationReceipt._base_manager.filter(receipt_id=ref).update(answer="not_applied")
    [first, *_] = _lines(people, deployment, report)["returned_lines"]
    assert first["standing"] == "not_examined" and "no longer stands" in first["said"]


def test_the_texts_of_a_trace_are_kept_when_they_are_asked_for_and_of_a_report_never(people, deployment):  # noqa: F811
    kept = _post(people["ada"], deployment, raw=LANGFUSE, form="langfuse", texts="keep")
    assert kept.status_code == 201 and kept.json()["outside_report"]["texts_kept"] is True
    [tool, _model] = _lines(people, deployment, kept.json()["outside_report"]["uuid"])["returned_lines"]
    assert tool["texts"][1]["text"] == WRITTEN
    assert _post(people["ada"], deployment, texts="keep").json()["code"] == "malformed"
    assert _post(people["ada"], deployment, raw=OTLP, form="otlp", texts="yes").json()["code"] == "malformed"
    assert _client(people["vic"]).get(_url(deployment)).json()["outside_report_count"] == 1
