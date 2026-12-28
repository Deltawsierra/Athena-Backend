"""A trace an agent's own tracing wrote, read to plain steps.

Two formats (:data:`FORMATS`), each as it is exported:

============  ==================================================================
``otlp``      OpenTelemetry's trace data as JSON: one document, or one to a line
``langfuse``  Langfuse's answer to a request for observations, or its list alone
============  ==================================================================

A step is a line as :mod:`.outside_formats` gives one, under the same bounds and with the
same care, and it claims one thing: :data:`~assurance.records.outside_formats.STEP`, that the
system which wrote the trace says a step was taken. That system is the one being looked at.
Its word is not evidence that a tool did anything, nor that a step it does not mention was
not taken.

**What people and models wrote is left out unless it is asked for** (``texts``). What is kept
is a short list of names known to hold none: which tool, which model, when, how it ended and
how much was used. Every other detail is counted and dropped, known or not, so a new name for
a prompt is never kept by mistake. Who used the system (a user, a session, a conversation) is
never kept, asked for or not. Asked for, what went in and what came out of a step is kept as
text, each cut at :data:`MAX_TEXT` characters.

Pure, as :mod:`.outside_formats` is.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any

from . import outside_formats as of

OTLP, LANGFUSE = "otlp", "langfuse"
TOOL, MODEL, AGENT, OTHER = "tool", "model", "agent", "other"

MAX_TEXT = 2_000
#: Nanoseconds since 1970 are longer than the integers a report otherwise holds.
_MOST = 2**64
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_ID = re.compile(r"[A-Za-z0-9+/=_.:-]{1,64}")

_TEXTS_LEFT_OUT = "texts that people or models wrote"
_WHO = "who used it"
_DETAILS = "other details"

# The attributes a step is read by. The names of OpenTelemetry's own conventions, of
# OpenInference's and of Langfuse's, as the libraries that write them spell them. OpenTelemetry
# keeps its names for generative AI in a repository of their own since 2026
# (github.com/open-telemetry/semantic-conventions-genai, model/gen-ai/registry.yaml, read on
# 28 December 2026): the counts for a cache and for reasoning, and the texts of a search and of
# a memory, are from there. The older names stay, since older libraries still write them.
_OPERATION, _TOOL_NAME = "gen_ai.operation.name", "gen_ai.tool.name"
_KIND_HERE, _TOOL_HERE = "openinference.span.kind", "tool.name"
_TYPE, _LEVEL = "langfuse.observation.type", "langfuse.observation.level"
_MODELS = ("gen_ai.response.model", "gen_ai.request.model", "langfuse.observation.model.name")
_USED = MappingProxyType(
    {"gen_ai.usage.input_tokens": "input tokens", "gen_ai.usage.output_tokens": "output tokens",
     "gen_ai.usage.cache_read.input_tokens": "input tokens read from a cache",
     "gen_ai.usage.cache_write.input_tokens": "input tokens written to a cache",
     "gen_ai.usage.reasoning.output_tokens": "output tokens spent on reasoning"})
_READ = frozenset({_OPERATION, _TOOL_NAME, _KIND_HERE, _TOOL_HERE, _TYPE, _LEVEL, *_MODELS, *_USED})
_PEOPLE = frozenset({"user.id", "session.id", "gen_ai.conversation.id", "gen_ai.realtime_session.id"})

#: Where a prompt, an argument or an answer is written, by each library that is known to
#: write one: the lists Langfuse's own exporter looks for media in.
_INPUTS = frozenset(
    {
        "langfuse.observation.input", "ai.prompt.messages", "ai.prompt", "ai.toolCall.args", "gcp.vertex.agent.llm_request",
        "gcp.vertex.agent.tool_call_args", "prompt", "mlflow.spanInputs", "traceloop.entity.input", "input.value",
        "pydantic_ai.all_messages", "gen_ai.system_instructions", "input", "gen_ai.input.messages",
        "gen_ai.tool.call.arguments", "genkit:input", "tool_arguments", "gen_ai.retrieval.query.text",
        "gen_ai.memory.query.text",
    }
)
_OUTPUTS = frozenset(
    {
        "langfuse.observation.output", "ai.response.text", "ai.result.text", "ai.toolCall.result", "ai.response.object",
        "ai.result.object", "ai.response.toolCalls", "ai.result.toolCalls", "gcp.vertex.agent.llm_response",
        "gcp.vertex.agent.tool_response", "all_messages_events", "mlflow.spanOutputs", "traceloop.entity.output",
        "output.value", "final_result", "output", "gen_ai.output.messages", "gen_ai.tool.call.result", "genkit:output",
        "tool_response", "gen_ai.retrieval.documents", "gen_ai.memory.records",
    }
)
_INPUT_PREFIXES = ("gen_ai.prompt.", "llm.input_messages")
_OUTPUT_PREFIXES = ("gen_ai.completion.", "llm.output_messages")


def read_trace(
    raw: bytes, form: str, *, texts: bool = False, clock: Callable[[], float] = time.monotonic,
) -> of.ReportRead:
    """The steps of ``raw``, a trace written in ``form``, or
    :class:`~assurance.records.outside_formats.ReportRefused`."""
    reader = FORMATS.get(form) if type(form) is str else None
    if reader is None:
        raise of.ReportRefused("format_unknown")
    return of.read_with(lambda given, reading: reader(given, reading, texts), raw, form, clock=clock)


# ------------------------------------------------------------------------ small parts


def _step(
    tool: str, kind: str, name: object, *, model: object, result: str, step: Mapping[str, str | None],
    counts: dict[str, int], said: Iterable[tuple[str, Any]], texts: bool, reading: of.Reading,
) -> dict:
    named, asked = of.shown(name, of.MAX_RULE)[0], of.shown(model, of.MAX_RULE)[0]
    says = {
        TOOL: f"called the tool {named}" if named else "called a tool that is not named",
        MODEL: f"asked the model {asked}" if asked else "asked a model that is not named",
        AGENT: f"ran the agent {named}" if named else "ran an agent that is not named",
    }.get(kind, f"took the step {named}" if named else "took a step that is not named")
    line = of.line(
        tool, named or kind, says, result, of.STEP, counts=counts,
        notes=[] if step["ended"] else ["the trace does not say when this ended"])
    line["step"] = {"kind": kind, "model": asked, **step}
    kept = []
    for what, value in said:
        if value in (None, "", [], {}):
            continue
        if not texts:
            reading.drop(_TEXTS_LEFT_OUT)
            continue
        written = value if type(value) is str else json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        text, cut = of.shown(written, MAX_TEXT)
        if text:
            kept.append({"what": what, "text": text, "cut": cut})
    if texts:
        line["texts"] = kept
    return line


def _id(value: object, *, needed: bool = False) -> str | None:
    if type(value) is str and _ID.fullmatch(value):
        return value
    if needed or value not in (None, ""):
        raise of.Unread
    return None


def _instant(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _used(name: str, value: object) -> dict[str, int]:
    return {name: value} if type(value) is int and 0 <= value < 2**53 else {}


# ---------------------------------------------------------------------- OpenTelemetry

_ENDED = MappingProxyType(
    {0: "not said", 1: "ok", 2: "error", "STATUS_CODE_UNSET": "not said", "STATUS_CODE_OK": "ok",
     "STATUS_CODE_ERROR": "error"})


def _otlp(raw: bytes, reading: of.Reading, texts: bool) -> None:
    try:
        documents = [of.parsed(raw, most=_MOST)]
    except of.ReportRefused as refused:
        rows = [row for row in raw.split(b"\n") if row.strip()]
        if refused.code != "report_not_readable" or not 1 < len(rows) <= of.MAX_ROWS:
            raise
        documents = (of.parsed(row, most=_MOST) for row in rows)
    named: dict[tuple[str, str], str] = {}
    for document in documents:
        reading.in_time()
        held = of.a_dict(document).get("resourceSpans")
        if type(held) is not list:
            raise of.ReportRefused("report_not_readable")
        for group in held:
            group = of.a_dict(group)
            about, _ = _attributes(of.a_dict(group.get("resource")).get("attributes"))
            who = (of.shown(about.get("service.name"), of.MAX_WORD)[0], of.shown(about.get("service.version"), of.MAX_WORD)[0])
            if who not in named:
                named[who] = reading.tool(who[0] or "a system that is not named", who[1], None)
            for scope in of.a_list(group.get("scopeSpans")):
                for span in of.a_list(of.a_dict(scope).get("spans")):
                    reading.row(lambda span=span, tool=named[who]: _otlp_step(tool, span, texts, reading))


def _otlp_step(tool: str, span: Any, texts: bool, reading: of.Reading) -> dict:
    span = of.a_dict(span)
    about, unread = _attributes(span.get("attributes"))
    operation, here, typed = about.get(_OPERATION), about.get(_KIND_HERE), about.get(_TYPE)
    model = next((about[name] for name in _MODELS if about.get(name)), None)
    name = span.get("name")
    if operation == "execute_tool" or here == "TOOL" or typed == "tool":
        kind, name = TOOL, about.get(_TOOL_NAME) or about.get(_TOOL_HERE) or (name if typed == "tool" else None)
    elif operation in ("invoke_agent", "create_agent") or typed == "agent":
        kind, name = AGENT, about.get("gen_ai.agent.name") or name
    elif model or typed in ("generation", "embedding"):
        kind = MODEL
    else:
        kind = OTHER
    status = of.a_dict(span.get("status"))
    code = status.get("code", 0)
    ended = _ENDED.get(code) if type(code) in (int, str) else None
    if ended is None or type(span.get("name")) is not str:
        raise of.Unread
    step = {
        "id": _id(span.get("spanId"), needed=True), "trace": _id(span.get("traceId"), needed=True),
        "parent": _id(span.get("parentSpanId")), "started": _nanoseconds(span.get("startTimeUnixNano")),
        "ended": _nanoseconds(span.get("endTimeUnixNano")),
    }
    said = [("input", value) for key, value in about.items() if key in _INPUTS or key.startswith(_INPUT_PREFIXES)]
    said += [("output", value) for key, value in about.items() if key in _OUTPUTS or key.startswith(_OUTPUT_PREFIXES)]
    texts_held = len(said)
    said.append(("status", status.get("message")))
    line = _step(
        tool, kind, name, model=model, result=ended, step=step, said=said, texts=texts, reading=reading,
        counts={what: value for key, name_ in _USED.items() for what, value in _used(name_, about.get(key)).items()})
    people = len(_PEOPLE & set(about))
    reading.drop(_WHO, people)
    reading.drop(_DETAILS, unread + len(about) - texts_held - people - len((_READ | {"gen_ai.agent.name"}) & set(about)))
    reading.drop("events", len(of.a_list(span.get("events"))))
    return line


def _nanoseconds(value: object) -> str | None:
    if type(value) is str and value.isascii() and value.isdecimal() and len(value) <= 20:
        value = int(value)
    if value in (None, "", 0):
        return None
    if type(value) is not int or not 0 < value < 4_102_444_800 * 10**9:
        raise of.Unread  # no time between 1970 and 2100
    return _instant(_EPOCH + timedelta(microseconds=value // 1000))


def _attributes(given: object) -> tuple[dict[str, Any], int]:
    """The attributes by their name, each as a plain value, and how many could not be read."""
    about, unread = {}, 0
    for one in of.a_list(given):
        key, value = of.a_dict(one).get("key"), of.a_dict(of.a_dict(one).get("value"))
        if type(key) is not str or key in about:
            unread += 1
        else:
            about[key] = _plain(value)
    return about, unread


def _plain(value: dict) -> Any:
    for name in ("stringValue", "boolValue", "doubleValue"):
        if name in value:
            return value[name]
    if "intValue" in value:
        number = value["intValue"]
        return int(number) if type(number) is str and re.fullmatch(r"-?[0-9]{1,19}", number) else number
    return value or None  # a list, a map or bytes: kept as it came, and only ever as a text asked for


# --------------------------------------------------------------------------- Langfuse

_LANGFUSE_KINDS = MappingProxyType({"TOOL": TOOL, "GENERATION": MODEL, "EMBEDDING": MODEL, "AGENT": AGENT})
#: What an observation is read by, and what holds what was written or who by. The model is
#: ``model`` in Langfuse's description of its API, and ``providedModelName`` in the answers its
#: own client describes (langfuse.com/docs/api-and-data-platform/features/public-api and
#: js.reference.langfuse.com, ObservationV2, both read on 28 December 2026): either is read.
_LANGFUSE_MODELS = ("model", "providedModelName")
_LANGFUSE_READ = frozenset(
    {"id", "traceId", "parentObservationId", "type", "name", "startTime", "endTime", "level", "usageDetails",
     *_LANGFUSE_MODELS})
_LANGFUSE_WHO = ("userId", "sessionId")
_LANGFUSE_TEXTS = MappingProxyType({"input": "input", "output": "output", "statusMessage": "status"})


def _langfuse(raw: bytes, reading: of.Reading, texts: bool) -> None:
    document = of.parsed(raw)
    more = None
    if type(document) is dict:
        more = of.a_dict(document.get("meta")).get("cursor")
        document = document.get("data")
    if type(document) is not list:
        raise of.ReportRefused("report_not_readable")
    # An answer that names a next page is not the whole of what was asked for.
    tool = reading.tool("Langfuse", None, False if more else None)
    for observation in document:
        reading.row(lambda one=observation: _langfuse_step(tool, one, texts, reading))


def _langfuse_step(tool: str, one: Any, texts: bool, reading: of.Reading) -> dict:
    if type(one) is not dict or type(one.get("type")) is not str:
        raise of.Unread
    used = {}
    for name, value in list(of.a_dict(one.get("usageDetails")).items())[:10]:
        used.update(_used(of.shown(name, of.MAX_WORD)[0], value))
    line = _step(
        tool, _LANGFUSE_KINDS.get(one["type"].upper(), OTHER), one.get("name"),
        model=next((one[name] for name in _LANGFUSE_MODELS if one.get(name)), None),
        result="error" if one.get("level") == "ERROR" else "not said", counts=used,
        step={
            "id": _id(one.get("id"), needed=True), "trace": _id(one.get("traceId")),
            "parent": _id(one.get("parentObservationId")), "started": _time(one.get("startTime")),
            "ended": _time(one.get("endTime")),
        },
        said=[(what, one.get(name)) for name, what in _LANGFUSE_TEXTS.items()], texts=texts, reading=reading)
    held = {name for name, value in one.items() if value not in (None, "", [], {})}
    reading.drop(_WHO, len(held & set(_LANGFUSE_WHO)))
    reading.drop(_DETAILS, len(held - _LANGFUSE_READ - set(_LANGFUSE_WHO) - set(_LANGFUSE_TEXTS)))
    return line


def _time(value: object) -> str | None:
    if value in (None, ""):
        return None
    try:
        when = datetime.fromisoformat(value) if type(value) is str and len(value) <= 40 else None
        if when is None or when.tzinfo is None:
            raise of.Unread
        return _instant(when)
    except (ValueError, OverflowError):
        raise of.Unread from None


#: Each format, and what reads it.
FORMATS: Mapping[str, Callable[[bytes, of.Reading, bool], None]] = MappingProxyType({OTLP: _otlp, LANGFUSE: _langfuse})
