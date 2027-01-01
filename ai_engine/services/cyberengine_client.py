import contextlib
import functools
import re
import threading
import time
from datetime import datetime
from urllib.parse import quote, urlencode

import requests
from django.conf import settings as django_settings
from django.conf import settings
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError
from urllib3.exceptions import HTTPError as _Urllib3Error
from urllib3.exceptions import ProxyError as _ProxyConnectError
from urllib3.exceptions import ReadTimeoutError as _ReadTimeoutError

from safety import outbound


# (connect, read). Overridable so a long scan can be given more room without
# editing source.
ENGINE_TIMEOUT = (
    float(getattr(django_settings, "CYBERENGINE_CONNECT_TIMEOUT", 3.05)),
    float(getattr(django_settings, "CYBERENGINE_READ_TIMEOUT", 60)),
)

# (connect, read) for the engine's own GET /health, which this backend's readiness
# route (config.readiness) asks within a 2 s bound. Its own pair, never
# ENGINE_TIMEOUT: under that long default a hung engine held the readiness check
# for the whole read timeout, and the check read "did not answer" from a thread
# still waiting. A liveness answer is a few bytes; an engine that cannot send them
# within this is not ready. Not read from settings, so no setting can stretch it
# past the readiness bound (tests/test_readiness_never_waits_on_a_slow_engine.py).
HEALTH_TIMEOUT = (0.5, 1.0)

# The whole of one /health ask, in seconds: connect, the status line and headers,
# and the body, however they arrive. HEALTH_TIMEOUT bounds each socket operation,
# not their sum, so an engine that sent a byte inside every read timeout -- one
# a second, say -- held the check for as long as it kept dripping. health() answers
# by this deadline whatever the engine does; it is inside readiness's 2 s bound,
# and not read from settings either.
HEALTH_DEADLINE_SECONDS = 1.5

# The most of a /health answer that is read: its contract is {"status": "ok"}.
MAX_HEALTH_BODY = 4 * 1024

# One /health ask in flight in this process at a time. The ask runs on a thread of
# its own, so health() can answer at its deadline. The ask ends there too: its
# connect, status line and headers are sent under the same deadline as a whole
# (safety.outbound's ``total=``, which shuts the ask's sockets down when it passes),
# and its body is read against it, so the thread outlives the deadline by one read
# of a dripped body at most. While an ask is in flight, health() answers at once
# that nothing is established rather than starting a second one.
_HEALTH_ASK = threading.BoundedSemaphore(1)


# How long to keep collecting a scan the engine is running for us, and how
# often to ask. Polling does not hold a connection, so this can be far longer
# than any read timeout: a scan that takes four minutes is now four minutes of
# waiting rather than a scan the engine ran and we recorded nothing about.
SCAN_COLLECT_SECONDS = float(getattr(django_settings, "CYBERENGINE_SCAN_TIMEOUT", 600))
SCAN_POLL_SECONDS = float(getattr(django_settings, "CYBERENGINE_POLL_INTERVAL", 2.0))

# Handed to the engine so a short scan answers on the first request and needs
# no polling at all. Comfortably inside the read timeout.
SCAN_INLINE_WAIT_SECONDS = 20.0


# How much of a bad response body goes into an exception message. The engine's
# body is not bounded by anything this process controls -- a proxy in front of
# it answers with its own error page, which can be large -- and an exception
# message becomes a log line, a traceback, and an API error field.
MAX_BODY_EXCERPT = 500


@contextlib.contextmanager
def _saying_none_of(logins):
    """An EngineError raised inside says none of ``logins`` -- the login a target the
    call carries was given (``outbound.logins_in``) -- nor does any exception it was
    raised from: an engine's refusal may quote the request back, target and all,
    and its text becomes a scan's error, its answer and its report. Only the
    exception's text changes; it is the same exception, raised the same way."""
    try:
        yield
    except EngineError as exc:
        if logins:
            outbound.quiet(exc, logins, urls=False)
        raise


def _saying_no_login_of_its_target(method):
    """``method`` -- ``self``, then the target URL it sends -- whose EngineError says none
    of the login that target carries (:func:`_saying_none_of`)."""
    @functools.wraps(method)
    def call(self, target, *args, **kwargs):
        with _saying_none_of([*outbound.logins_in(target), *kwargs.get("withheld", ())]):
            return method(self, target, *args, **kwargs)
    return call


def _type_of(exc: BaseException | None) -> str:
    """The type of what ``exc`` was raised from, for a sentence: `` (ReadTimeout)``, or
    nothing. A type names no host and quotes no body."""
    cause = getattr(exc, "__cause__", None)
    return f" ({type(cause).__name__})" if cause is not None else ""


#: What an engine that takes no work begins its refusal with, and what is said of it. An
#: operator acts on these, so they are told apart from any other refusal, in our words.
_STOPPED_ENGINE = {
    "the engine is paused": "the engine is paused",
    "the engine is stood_down": "the engine is stood down",
    "the engine is terminated": "the engine is terminated",
    "the engine's process-wide stop is in force": "the engine is holding itself and takes no work",
}
_STOPPED_ENGINE_SAID = re.compile(r'"detail"\s*:\s*"(' + "|".join(map(re.escape, _STOPPED_ENGINE)) + ")")

#: How the engine writes an exception it ended a run with: its type, then its text.
_ERROR_TYPE = re.compile(r"((?:[A-Za-z_]\w*\.)*[A-Z]\w{0,60}(?:Error|Exception|Timeout|Interrupt))(?::|\s*$)")


def _refusal(resp: requests.Response) -> str:
    """A refusal by its status, and that the engine is stopped where it says so. Looked
    for in the head of the body, never parsed: a stop's refusal is read here too."""
    said = _STOPPED_ENGINE_SAID.search(resp.text[:MAX_BODY_EXCERPT])
    return f"HTTP {resp.status_code}" + (f": {_STOPPED_ENGINE[said.group(1)]}" if said else "")


def _named_type(error) -> str:
    """`` (OperationalError)`` for a sentence, or nothing where ``error`` names no type."""
    named = failure_type(error)
    return f" ({named})" if named else ""


def failure_type(error) -> str | None:
    """The type a run's recorded ``error`` begins with (``OperationalError: ...``), or None.
    The text after it is the engine's: it can name a path, a host or a row."""
    found = _ERROR_TYPE.match(error) if isinstance(error, str) else None
    return found.group(1) if found else None


def _no_health_answer(why: str) -> "EngineError":
    """The engine did not answer /health in time: unreachable, raised from a requests
    timeout (``from requests.ReadTimeout(why)``), which readiness reads as ``unknown``
    (nothing is established), never ``degraded``."""
    return EngineError(f"Engine unreachable: {why}", kind=ENGINE_UNREACHABLE)


def _excerpt(text: str) -> str:
    """The head of a response body, with the full size named rather than lost."""
    if len(text) <= MAX_BODY_EXCERPT:
        return text
    return f"{text[:MAX_BODY_EXCERPT]}... ({len(text)} characters total)"


#: What KIND of engine failure this was, as a stable token rather than a sentence.
#:
#: The message is for a log. It carries the engine's own words -- its host and port
#: from ``requests``, up to ``MAX_BODY_EXCERPT`` of whatever body it answered with --
#: and this file's own comment above already says where such a message ends up: "a
#: log line, a traceback, and an API error field". The last of those is the problem.
#: ``assurance`` serves an unsigned receipt whose ``reason`` was ``str(exc)``, so a
#: deployment whose engine was unreachable published, to every authenticated reader:
#:
#:     Engine unreachable: HTTPConnectionPool(host='cyberengine.internal', port=8443)
#:     ... Failed to resolve 'cyberengine.internal'
#:
#: and a 500 from the engine published up to 500 characters of its traceback --
#: source paths, a key path, an upstream address. None of that is the reader's
#: business and none of it was ever on the signed route.
#:
#: So a caller that must TELL a reader what happened reads these instead. They carry
#: no text the engine chose.
ENGINE_UNREACHABLE = "unreachable"
ENGINE_REFUSED = "refused"
ENGINE_UNREADABLE = "unreadable"
ENGINE_RUN_FAILED = "run_failed"
ENGINE_STILL_RUNNING = "still_running"
#: A scan launch whose answer this process never read, although the request may
#: have reached the engine: see :class:`LaunchOutcomeUnknown`. Never a failure.
ENGINE_OUTCOME_UNKNOWN = "outcome_unknown"
#: A stop the engine has, and that is not in force yet: see :class:`StopNotInForceYet`.
ENGINE_STOP_NOT_IN_FORCE = "stop_not_in_force_yet"

ENGINE_FAILURE_KINDS = (
    ENGINE_UNREACHABLE,
    ENGINE_REFUSED,
    ENGINE_UNREADABLE,
    ENGINE_RUN_FAILED,
    ENGINE_STILL_RUNNING,
    ENGINE_OUTCOME_UNKNOWN,
    ENGINE_STOP_NOT_IN_FORCE,
)

#: What the engine said of a run's stop, as :meth:`CyberEngineClient.abort_scan` returns
#: it: in force; or nothing was left to stop, the run having ended, or the engine having
#: no such run to show this backend's key.
STOP_IN_FORCE = "in_force"
STOP_NOT_RUNNING = "not_running"
STOP_NO_SUCH_RUN = "no_such_run"

#: The headers the engine says when it took a stop into force in, and why it names no such
#: instant (athena-engine, engine/evidence/stop_acceptance.py). Its signature is not
#: checked here, and nothing here says it was.
STOP_ACCEPTED_AT_HEADER = "X-Stop-Accepted-At"
STOP_NOT_ACCEPTED_HEADER = "X-Stop-Acceptance-Unavailable"
#: The most of the engine's reason that is repeated: its own bound on that header.
MAX_STOP_REASON = 300

#: The header a scan launch carries its key in, and the one the engine marks a
#: replayed answer with (athena-engine #77, engine/utils/idempotency.py).
IDEMPOTENCY_HEADER = "Idempotency-Key"
REPLAYED_HEADER = "Idempotent-Replayed"
#: The object #77 puts on a 409 or 422 about a key it already holds.
KEY_RECORD = "idempotency"


class EngineError(Exception):
    """A call to the engine did not produce an answer this process can use.

    ``kind`` is one of :data:`ENGINE_FAILURE_KINDS` and ``status`` is the engine's
    HTTP status where there was one. Both are structured so a caller can describe
    the failure without quoting the message -- see the note above
    :data:`ENGINE_UNREACHABLE`.

    ``kind`` has no default. A default would be taken by every raise site nobody
    updated, and the value of the field is that it is always the right one: a caller
    branching on a kind that silently means "some other failure" is back to reading
    the message.

    ``run_id`` is the engine's run this failure is about, where the engine named
    one: the id ``POST /api/scans/{run_id}/abort`` stops. It is carried so that a
    caller recording the failure can never be the place the only handle on a
    run was dropped. None when the engine named no run -- or named one whose
    work, it said, never started (athena-engine #71's 500 ``state: "failed"``,
    and its 429): there is nothing to stop, and nothing is recorded.

    ``told`` is what a reader may be told: an answer, a scan's record, a report. It is
    this service's words and never the engine's. A raise site gives its own where it can
    say more than the kind does; one that gives none is told by its kind, never by its
    message, so nothing is published by leaving it out.

    ``ended_with`` and ``reason`` are of a run that was stopped: what it had then, and the
    engine's reason as it gave it. None of any other failure.
    """

    def __init__(self, message: str, *, kind: str, status: int | None = None,
                 run_id: str | None = None, told: str | None = None,
                 ended_with: dict | None = None, reason: str | None = None) -> None:
        super().__init__(message)
        if kind not in ENGINE_FAILURE_KINDS:
            raise ValueError(f"unknown engine failure kind {kind!r}")
        self.kind = kind
        self.status = status
        self.run_id = run_id
        self._told = told
        self.ended_with = ended_with
        self.reason = reason

    @property
    def told(self) -> str:
        if self._told is not None:
            return self._told
        answered = f" (HTTP {self.status})" if self.status is not None else ""
        return f"{_TOLD_BY_KIND[self.kind]}{_type_of(self)}{answered}."


#: What a failure is told as when its raise site said nothing of its own.
_TOLD_BY_KIND = {
    ENGINE_UNREACHABLE: "The engine did not answer",
    ENGINE_REFUSED: "The engine refused this",
    ENGINE_UNREADABLE: "The engine answered with something this service could not read",
    ENGINE_RUN_FAILED: "The run failed on the engine",
    ENGINE_STILL_RUNNING: "The engine is still running this",
    ENGINE_OUTCOME_UNKNOWN: "No answer the engine wrote came back, so whether this started anything is unknown",
    ENGINE_STOP_NOT_IN_FORCE: "The engine has the stop and does not say it is in force",
}


class ScanStillRunning(EngineError):
    """
    We stopped collecting before the engine finished.

    Carries the run id, because the scan is still going and its result can be
    collected later. Losing that id is how a scan becomes work the engine did
    for a customer that nobody has a record of.
    """

    def __init__(self, message: str, run_id: str, *, told: str | None = None):
        super().__init__(message, kind=ENGINE_STILL_RUNNING, run_id=run_id, told=told)


class ScanUncollected(ScanStillRunning):
    """
    The engine took the scan, and then could not be read about it.

    A status read that failed -- the engine unreachable, or answering 5xx, which
    under athena-engine #71 is exactly what a registry answering "database is
    locked" produces -- says nothing about the run: it may still be scanning the
    customer. So it is read as a scan still running, with its run id, never as
    a failed scan with the id thrown away.
    """


class StopNotInForceYet(EngineError):
    """The engine has a run's stop, and it is not in force yet: the process that answered
    does not hold the run, and the registry write that stops it has not completed. The run
    goes on.

    Raised, never returned, so that no caller can take it for a stop that landed: the stop
    is still OWED. The engine tries its write again, from that one process's memory, and
    says nothing more of it to anybody, so only a stop sent again can show that it is in
    force -- and a stop sent twice is one stop. ``why`` is the engine's reason, or None
    where it gave none."""

    def __init__(self, run_id: str, why: str | None, *, status: int | None = None) -> None:
        said = (f"and does not say it is in force: {why}" if why
                else "and does not say it is in force, so it is read as not in force yet")
        super().__init__(
            f"The engine has the stop for run {run_id} {said}. The run may still be going.",
            kind=ENGINE_STOP_NOT_IN_FORCE, status=status, run_id=run_id,
        )
        self.why = why


class LaunchOutcomeUnknown(EngineError):
    """A scan launch that may have reached the engine, and whose answer was lost.

    The request was written, or may have been, and no answer the engine wrote came
    back: the read timed out, the connection broke after the request went out, a
    gateway answered 502 or 504 in the engine's place, or a 5xx carried nothing the
    engine wrote. The engine may have registered a run and be scanning the customer.
    So this is never a failed scan -- FAILED on a timeout after the commit licenses a
    second launch (P3.8) -- and never a started one. It is UNKNOWN until it is
    reconciled: the same launch sent again with the same Idempotency-Key, which
    athena-engine #77 answers with the first launch's answer and starts nothing.

    A launch that certainly never reached the engine (the connection was never
    made) is not this: it is ``ENGINE_UNREACHABLE``, and nothing was sent.
    """

    def __init__(self, message: str, *, status: int | None = None, told: str | None = None) -> None:
        super().__init__(message, kind=ENGINE_OUTCOME_UNKNOWN, status=status, told=told)


class LaunchNotLookedUp(EngineError):
    """A launch lookup (:meth:`CyberEngineClient.lookup_launch`) that got no answer the
    engine marked as one, in a state this backend knows. It says nothing about the
    launch: a Stop owed on it stays owed. ``kind`` and ``status`` say what came back."""


#: What marks an answer as a launch lookup's, and the states one can name: a run, no
#: run, not known yet, and a key no launch reached the engine with.
ANSWER_LAUNCH_LOOKUP = "launch_lookup"
LAUNCH_RUN = "run"
LAUNCH_NO_RUN = "no_run"
LAUNCH_UNKNOWN = "unknown"
LAUNCH_FENCED = "fenced"
LAUNCH_STATES = (LAUNCH_RUN, LAUNCH_NO_RUN, LAUNCH_UNKNOWN, LAUNCH_FENCED)

#: The longest a launch lookup waits to read its answer, in seconds, or ENGINE_TIMEOUT's
#: read limit where that is shorter: the engine answers one, or says it cannot, in under
#: half a second, so a longer wait only holds up the next owed Stop.
LOOKUP_READ_SECONDS = 5.0

#: What ``requests`` raises before it opens any connection: nothing was sent.
_RAISED_BEFORE_CONNECTING = (
    requests.exceptions.ConnectTimeout,
    requests.exceptions.URLRequired,
    requests.exceptions.MissingSchema,
    requests.exceptions.InvalidSchema,
    requests.exceptions.InvalidURL,
    requests.exceptions.InvalidHeader,
    requests.exceptions.InvalidJSONError,
)


def _never_reached_the_engine(exc: BaseException | None) -> bool:
    """Whether ``exc`` proves that a request never left this process for the engine.

    Only a connection that was never made proves it: refused, no route to the host,
    a name that did not resolve, a connect that timed out -- to the engine, or to a
    proxy in front of it -- and a request ``requests`` refused to prepare. Anything
    else can come after the request's bytes were written: a read that timed out, a
    reset, a body that broke off, a TLS failure (which cannot be placed before or
    after the write). None of those says the engine did not get it."""
    if isinstance(exc, _RAISED_BEFORE_CONNECTING):
        return True
    if not isinstance(exc, requests.exceptions.ConnectionError):
        return False
    # requests wraps urllib3's MaxRetryError, whose `reason` is what failed.
    reason = getattr(exc.args[0], "reason", None) if exc.args else None
    if isinstance(reason, _ProxyConnectError):
        reason = getattr(reason, "original_error", None)
    return isinstance(reason, (NewConnectionError, ConnectTimeoutError))


def _run_id_of(value) -> str | None:
    """The id a run is named by, as text, or None when there is no usable one.

    A number is its digits: engine main names a retest's scan record by an
    integer, and a run id that is read as absent is a run nothing can name.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str) and value.strip():
        return value
    return None


#: How deeply an engine answer may nest before it is unreadable. The engine's
#: answers nest a handful of levels; a body nested deeper is not one of them, and
#: parsed it raised RecursionError -- not a ValueError, so straight past every
#: reader here and out of the scan view as a 500 with the scan left pending and
#: its run id dropped (round 4, E1).
MAX_JSON_DEPTH = 64

#: The most of an engine answer this backend will look at, in bytes. A body longer
#: than this is unreadable: it is neither scanned nor parsed, whatever it says. The
#: engine's answers are a few kilobytes; a finding list is the largest of them. The
#: bound is what keeps the depth check (below) and the parser a bounded amount of
#: work on any answer, whoever sent it.
MAX_PARSE_BODY = int(getattr(django_settings, "CYBERENGINE_MAX_PARSE_BODY", 8 * 1024 * 1024))

#: The bound for an answer read on the stop lane (:meth:`CyberEngineClient.failsafe_state`,
#: read by the failsafe state view, safety.stops): the engine's governor state and its
#: hold are a few fields. Nothing on the stop lane waits on parsing more than this.
MAX_STOP_LANE_BODY = 64 * 1024

#: The characters that move the depth check's state: brackets, and a string's
#: quotes and escapes. Everything else is skipped by the regex engine in one
#: linear search, never looked at from Python.
_JSON_STRUCTURE = re.compile(r'[\[\]{}"\\]')


def _nesting_depth(text: str, limit: int = MAX_JSON_DEPTH) -> int:
    """How deeply ``text`` nests arrays and objects, strings ignored: one linear
    pass, never recursive, that stops as soon as the depth passes ``limit`` (and
    returns that depth).

    A character scanner. It tracks whether it is inside a string and whether the
    next character is escaped, and counts brackets only outside strings. A string
    that never ends -- a body cut off inside one -- is inside a string to the end.

    It was a regex that stripped strings first (``"(?:[^"\\\\]|\\\\.)*"``). On a body
    cut off inside a string that carries escaped quotes -- a truncated finding
    whose evidence is a captured page, ``<a href=\\"...\\">`` -- every escaped
    quote started a match that ran to the end and failed: quadratic, and held the
    GIL throughout. A 62 KB answer took 12.7 s, and the failsafe state view (a
    stop-lane read with a 2 s deadline) and a contradiction on another thread of the
    worker both waited it out (round 5, E1/E2)."""
    depth = deepest = 0
    in_string = False
    escaped_until = -1
    for match in _JSON_STRUCTURE.finditer(text):
        at = match.start()
        if at < escaped_until:
            # The character after a backslash inside a string: escaped, whatever it is.
            continue
        char = match.group()
        if in_string:
            if char == "\\":
                escaped_until = at + 2
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > deepest:
                deepest = depth
                if deepest > limit:
                    return deepest
        elif char in "]}":
            depth -= 1
    return deepest


def _json_of(resp: requests.Response, *, max_body: int | None = None):
    """``resp``'s body as JSON, or ValueError when it cannot be read: longer than
    ``max_body`` bytes (:data:`MAX_PARSE_BODY` by default: neither scanned nor
    parsed), not JSON, or nested past :data:`MAX_JSON_DEPTH` (checked before it is
    parsed, and a RecursionError from the parser is the same answer)."""
    limit = MAX_PARSE_BODY if max_body is None else max_body
    content = resp.content or b""
    if len(content) > limit:
        raise ValueError(f"the body is {len(content)} bytes, past the {limit} this backend reads")
    text = resp.text
    if _nesting_depth(text) > MAX_JSON_DEPTH:
        raise ValueError(f"the body nests deeper than {MAX_JSON_DEPTH} levels")
    try:
        return resp.json()
    except RecursionError as exc:
        raise ValueError("the body nests too deeply to be read") from exc


#: The states a stop puts a run in: its work is to end at its next check, or has ended.
_STOPPING = "aborting"


def _stop_accepted_at(resp: requests.Response) -> str | None:
    """The instant the engine says it took a stop into force, as it wrote it, or None where
    it states none that can be read as one. Never raises."""
    said = resp.headers.get(STOP_ACCEPTED_AT_HEADER) or ""
    if len(said) > 64:
        return None
    try:
        at = datetime.fromisoformat(said.strip())
    except ValueError:
        return None
    return said.strip() if at.tzinfo is not None else None


def _why_not_in_force(resp: requests.Response) -> str | None:
    """The engine's reason for naming no instant, one bounded line of it, or None."""
    said = resp.headers.get(STOP_NOT_ACCEPTED_HEADER) or ""
    return "".join(char if char.isprintable() else "?" for char in said)[:MAX_STOP_REASON].strip() or None


def _stop_is_in_force(resp: requests.Response, state: str | None, accepted_at: str | None) -> bool:
    """Whether an answer that a stop is not in the engine's registry says it is in force
    all the same: in the process that answered, which runs the work.

    The instant it names says so. Where the engine gives a reason for naming none, it is
    not, whatever ``state`` reads. An engine from before those headers says only ``state``:
    ``aborting`` for a run it holds, and null for one it does not."""
    if accepted_at is not None:
        return True
    return _why_not_in_force(resp) is None and state in (_STOPPING, RUN_ABORTED)


def _in_force_detail(run_id: str, state: str | None, accepted_at: str | None, *, recorded: bool) -> str:
    """What is said of a stop the engine has in force: that, and no more. A run whose stop
    is in force has ended only when the engine says ``aborted``."""
    at = f" at {accepted_at}, by its own clock" if accepted_at else ""
    ended = {
        RUN_ABORTED: "The run has ended.",
        _STOPPING: "The run's work ends at its next check.",
    }.get(state, "It does not say whether the run has ended.")
    unwritten = "" if recorded else " It had not written the stop to its registry when it answered."
    return f"The engine says it took the stop for run {run_id} into force{at} (state {state!r}). {ended}{unwritten}"


class ExposureReceiptRefused(EngineError):
    """The engine read a Financial Exposure Receipt and refused to sign it: a 400 whose
    ``detail`` is ``{"code": <mythos_core.exposure_receipt's code>, "reason": ...}``
    (athena-engine #88, which validates the document with core before it signs).
    The document was refused, by the rule ``code`` names; the signer is not
    unavailable, and a caller must not say it is. ``code`` is as the engine sent it:
    the receipt service carries it as core's only where it is one of core's own
    (``exposure_receipt.MALFORMED_CODES``), and shows any other."""

    def __init__(self, message: str, *, code: str, reason: str, status: int) -> None:
        super().__init__(message, kind=ENGINE_REFUSED, status=status)
        self.code = code
        self.reason = reason


class RecoveryReceiptRefused(EngineError):
    """The engine answered a recovery receipt's sign request with a refusal that names
    its code: ``detail`` is ``{"code": ..., "reason": ...}`` (Athena-Engine's
    ``POST /api/assurance/recovery-receipt/sign``, the exposure route's shape). A 400
    is the document refused by ``mythos_core.recovery_receipt``'s rule ``code`` names,
    as :class:`ExposureReceiptRefused` is; any other status is the engine refusing to
    sign at all, its own code carried (a 503 ``signer_not_configured``, say). ``status``
    says which. ``code`` is as the engine sent it, and the issuer
    (:mod:`assurance.recovery_receipts`) carries it as the engine's."""

    def __init__(self, message: str, *, code: str, reason: str, status: int) -> None:
        super().__init__(message, kind=ENGINE_REFUSED, status=status)
        self.code = code
        self.reason = reason


#: How every recovery-receipt-signer key the engine issues begins (athena-engine #146).
RECOVERY_SIGNER_PREFIX = "ce_rr_"

#: A refusal code as core spells one: lowercase ASCII words joined by ``_``.
_REFUSAL_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
#: The most of an engine's refusal reason a caller is handed.
_REFUSAL_REASON_MAX = 500


def _document_refusal(resp: requests.Response) -> tuple[str, str] | None:
    """The core code and reason of an engine 400 that refused a document
    (``{"detail": {"code": ..., "reason": ...}}``), or None for any other body."""
    try:
        body = _json_of(resp)
    except ValueError:
        return None
    detail = body.get("detail") if isinstance(body, dict) else None
    if not isinstance(detail, dict):
        return None
    code, reason = detail.get("code"), detail.get("reason")
    if not isinstance(code, str) or not _REFUSAL_CODE.fullmatch(code) or not isinstance(reason, str):
        return None
    return code, reason[:_REFUSAL_REASON_MAX]


def _header_run_id(resp: requests.Response) -> str | None:
    """The run #71 names in ``X-Run-Id``. Read where the body cannot be: a proxy
    that replaced a 500's body with its own page keeps the engine's headers, and
    the header is then the only handle on a run that may be scanning the customer."""
    return _run_id_of((resp.headers or {}).get("X-Run-Id"))


def _body_run_id(resp: requests.Response) -> str | None:
    """The run ``resp``'s body names in ``run_id``, whatever its shape, or None: an
    unreadable body, or a readable one that names no run.

    Round 5 (E3): the engine's ``X-Run-Id`` is honoured WHENEVER the body names no
    run -- not only when the body cannot be read. A proxy's own JSON or HTML page
    on a 200 or a 502, and a #71 status whose ``run_id`` was lost, all name no run
    while the header does; each was read as a refusal, a failure or (a 200 with no
    ``answer``) an old engine's synchronous result, and the only handle on a run
    that may be scanning the customer was dropped. A body that names its run is
    read by what it says (a 429's or a failed-before-start 500's run never started)."""
    try:
        body = _json_of(resp)
    except ValueError:
        return None
    return _run_id_of(body.get("run_id")) if isinstance(body, dict) else None


#: The one field athena-engine #71 answers every launch with, saying which of
#: its two shapes this is. Engine main sends no such field. Which contract
#: answered is read from it and from nothing else -- never guessed from which
#: keys happen to be present -- and a value that is neither is a shape this
#: backend does not read.
ANSWER_FIELD = "answer"
ANSWER_STATUS = "status"
ANSWER_VERDICT = "verdict"

#: The states the engine's run registry ends a run in.
RUN_COMPLETED = "completed"
RUN_FAILED = "failed"
RUN_ABORTED = "aborted"
#: The states a run has ended in; any other state -- going (``queued``, ``running``,
#: ``aborting``: a stop not landed yet), none, or one this backend does not know --
#: is a run not known to have ended, which may still be going and is stoppable by
#: its id.
_RUN_ENDS = (RUN_COMPLETED, RUN_FAILED, RUN_ABORTED)

#: What the engine's own 404 says about a run it does not have (api/server.py). Only
#: this body, not a 404 anything else wrote, says there is no such run.
NO_SUCH_RUN = "No such scan run"


def run_has_ended(record) -> bool:
    """Whether a run's record (:meth:`CyberEngineClient.read_scan_run`) says the run
    ended in a state this backend reads: ``done`` and one of :data:`_RUN_ENDS`."""
    return isinstance(record, dict) and record.get("done") is True and record.get("state") in _RUN_ENDS


class CyberEngineClient:
    """
    Thin HTTP client for the external Cybersecurity AI Engine.
    Django contains NO AI logic.
    """

    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip("/")
        self.headers = {
            "X-API-Key": api_key,
            "Content-Type": "application/json",
        }

    @classmethod
    def from_settings(cls):
        if not settings.CYBERENGINE_OPERATOR_KEY:
            raise RuntimeError("CYBERENGINE_OPERATOR_KEY is not configured")

        if not settings.CYBERENGINE_URL:
            raise RuntimeError("CYBERENGINE_URL is not configured")

        return cls(
            base_url=settings.CYBERENGINE_URL,
            api_key=settings.CYBERENGINE_OPERATOR_KEY,
        )

    @classmethod
    def for_receipt_signing(cls):
        """A client holding the engine's receipt-signer key, and never the operator key.

        The engine issues that key for one route, ``POST
        /api/economics/exposure-receipt/sign`` (athena-engine ``start_engine.py
        --signer-key``), and refuses it on every other: it cannot scan, stop, pause,
        approve or read anything but the public keyring. The receipt service signs
        and fetches the keyring with this client alone (``receipt_service.engine_signer``
        and ``engine_keyring``), so an analyst asking for a receipt no longer puts the
        operator key in play. Every other call, the stop path's among them, keeps
        :meth:`from_settings` and the operator key, unchanged.

        Read by its literal setting name. With none configured this raises
        ``RuntimeError``, as :meth:`from_settings` does for its own key, and the
        receipt service answers that as it always has (``signer_unavailable``): it
        never falls back to the operator key."""
        signer_key = getattr(settings, "CYBERENGINE_ECONOMICS_SIGNER_KEY", "")
        if not signer_key:
            raise RuntimeError("CYBERENGINE_ECONOMICS_SIGNER_KEY is not configured")

        if not settings.CYBERENGINE_URL:
            raise RuntimeError("CYBERENGINE_URL is not configured")

        return cls(base_url=settings.CYBERENGINE_URL, api_key=signer_key)

    @classmethod
    def for_recovery_receipt_signing(cls):
        """A client holding the engine's recovery-receipt-signer key, and never another.

        The engine issues that key (``ce_rr_``, athena-engine ``start_engine.py
        --recovery-signer-key``) for one route, ``POST
        /api/assurance/recovery-receipt/sign``, which takes it ALONE: an operator key, or
        the exposure route's receipt-signer key, is refused there (403). The recovery
        receipt issuer (``assurance.recovery_receipts``) signs, and reads the public
        keyring, with this client alone; every other call keeps its own key.

        Read by its literal setting name. With none configured, or with one that is not a
        recovery-receipt-signer key (no ``ce_rr_`` prefix, or the operator key itself),
        this raises ``RuntimeError`` naming the setting and never its value, and nothing
        is sent: it never falls back to the operator key or to the exposure signer's."""
        signer_key = getattr(settings, "CYBERENGINE_RECOVERY_SIGNER_KEY", "")
        if not signer_key:
            raise RuntimeError("CYBERENGINE_RECOVERY_SIGNER_KEY is not configured")
        if (
            not isinstance(signer_key, str)
            or not signer_key.startswith(RECOVERY_SIGNER_PREFIX)
            or signer_key == getattr(settings, "CYBERENGINE_OPERATOR_KEY", "")
        ):
            raise RuntimeError(
                f"CYBERENGINE_RECOVERY_SIGNER_KEY is not a recovery-receipt-signer key ({RECOVERY_SIGNER_PREFIX}...)"
            )

        if not settings.CYBERENGINE_URL:
            raise RuntimeError("CYBERENGINE_URL is not configured")

        return cls(base_url=settings.CYBERENGINE_URL, api_key=signer_key)

    def _read_json(self, resp: requests.Response, path: str, *, max_body: int | None = None) -> dict:
        """
        The body of a successful engine response, as the object it must be.

        This exists because resp.json() used to be called outside the try
        blocks below. EngineError is this client's whole contract with the
        nine places that handle an engine which cannot answer -- the two
        views modules, preflight, and the approve_deployment command -- and
        a 2xx response whose body is not JSON raised JSONDecodeError straight
        past all of them. An engine fronted by a proxy that answers 200 with
        an HTML holding page, or a write truncated mid-object, read as a bug
        in this process rather than as a bad answer from the engine.

        A body that decodes to something other than an object is the same
        failure one step later: every caller and this file's own annotations
        say dict, so a JSON null or list travels as far as the first .get()
        and surfaces as an AttributeError with no mention of the engine.
        """
        try:
            body = _json_of(resp, max_body=max_body)
        except ValueError as exc:
            raise EngineError(
                f"Engine returned a body that is not JSON from {path} "
                f"(status {resp.status_code}): {_excerpt(resp.text)}",
                kind=ENGINE_UNREADABLE,
                status=resp.status_code,
            ) from exc

        if not isinstance(body, dict):
            raise EngineError(
                f"Engine returned {type(body).__name__}, not an object, from "
                f"{path} (status {resp.status_code}): {_excerpt(resp.text)}",
                kind=ENGINE_UNREADABLE,
                status=resp.status_code,
            )

        return body

    def _send_get(self, path: str, *, timeout=None, stream: bool = False, total=None) -> requests.Response:
        """The engine's answer to a GET, whatever its status; raises only when there was
        none. ``timeout`` is ENGINE_TIMEOUT unless the caller names its own. ``stream``:
        the body is left for the caller to read (health() alone asks for it).
        ``total``: seconds the whole send may take, up to the headers when ``stream``
        is set (safety.outbound's ``total=``; health() alone asks for it). A call
        that names none is sent exactly as before, with no timer and no thread."""
        streamed = {"stream": True} if stream else {}
        if total is not None:
            streamed["total"] = total
        try:
            # The engine's lane (safety.outbound): a redirect followed only while it
            # stays on the engine's host, the environment's proxy and nothing else
            # from the environment (no .netrc), and no credential quoted if it fails.
            return outbound.get(
                f"{self.base_url}{path}", headers=self.headers,
                timeout=ENGINE_TIMEOUT if timeout is None else timeout, engine=True,
                **streamed,
            )
        except requests.RequestException as e:
            raise EngineError(f"Engine unreachable: {e}", kind=ENGINE_UNREACHABLE) from e

    def _send_post(self, path: str, payload: dict, headers: dict | None = None, *,
                   logins=(), timeout=None) -> requests.Response:
        """The engine's answer to a POST, whatever its status; raises only when there was
        none. ``headers`` are sent beside the client's own; ``logins`` (a target's, which
        the payload carries) are quoted by no error. ``timeout`` is ENGINE_TIMEOUT unless
        the caller names its own."""
        try:
            return outbound.post(
                f"{self.base_url}{path}",
                json=payload,
                headers={**self.headers, **headers} if headers else self.headers,
                # A connect and read pair. This was a single value of 1000 seconds,
                # commented as preventing worker starvation, which is what it
                # caused: one hung engine call pinned a worker for 17 minutes.
                timeout=ENGINE_TIMEOUT if timeout is None else timeout,
                engine=True,
                also_withhold=logins,
            )
        except requests.RequestException as e:
            raise EngineError(f"Engine unreachable: {e}", kind=ENGINE_UNREACHABLE) from e

    @staticmethod
    def _refused(resp: requests.Response) -> EngineError:
        return EngineError(
            f"Engine error {resp.status_code}: {_excerpt(resp.text)}",
            kind=ENGINE_REFUSED,
            status=resp.status_code,
            told=f"The engine refused this ({_refusal(resp)}).",
        )

    def _get(self, path: str, *, max_body: int | None = None) -> dict:
        resp = self._send_get(path)
        if not (200 <= resp.status_code < 300):
            raise self._refused(resp)
        return self._read_json(resp, path, max_body=max_body)

    def _post(self, path: str, payload: dict, *, logins=()) -> dict:
        with _saying_none_of(logins):
            resp = self._send_post(path, payload, logins=logins)
            if not (200 <= resp.status_code < 300):
                raise self._refused(resp)
            return self._read_json(resp, path)

    @staticmethod
    def _status_answer(resp: requests.Response) -> dict | None:
        """A body that is athena-engine #71's ``answer: "status"`` object, or None.

        Read from a non-2xx answer, where #71 still names the run it registered.
        Anything else -- engine main's error bodies, a proxy's page -- is None,
        and the caller reads the answer as the refusal it always was.
        """
        try:
            body = _json_of(resp)
        except ValueError:
            return None
        if isinstance(body, dict) and body.get(ANSWER_FIELD) == ANSWER_STATUS:
            return body
        return None

    def _collect(self, run_id: str, on_run, collect_seconds: float | None = None) -> dict:
        """Collect a run the engine named for a launch, once ``on_run`` has it, for at
        most ``collect_seconds`` (:meth:`collect_scan`)."""
        if on_run is not None:
            on_run(run_id)
        return self.collect_scan(run_id, collect_seconds=collect_seconds)

    @staticmethod
    def _key_held(resp: requests.Response) -> str | None:
        """Why the outcome is unknown, when ``resp`` is athena-engine #77 saying it holds
        this launch's key already -- a 409 (no answer recorded under it: still in
        flight, or it raised before it answered) or a 422 (held for another request)
        carrying its ``idempotency`` record. Either names no run. None otherwise."""
        if resp.status_code not in (409, 422):
            return None
        try:
            body = _json_of(resp)
        except ValueError:
            return None
        record = body.get(KEY_RECORD) if isinstance(body, dict) else None
        if not isinstance(record, dict):
            return None
        held = "with no answer recorded" if resp.status_code == 409 else "for a different request"
        state, since = record.get("state"), record.get("since")
        said = f", state {state}" if state in ("in_flight", "done", "unknown") else ""
        if isinstance(since, str) and len(since) <= 40:
            with contextlib.suppress(ValueError):
                said += f", since {datetime.fromisoformat(since).isoformat()}"
        return (
            f"The engine holds this launch's Idempotency-Key {held} (HTTP {resp.status_code}{said}). "
            f"It names no run, so whether the launch started one is still unknown."
        )

    @staticmethod
    def _said(resp: requests.Response) -> str:
        """The reason the engine gave for a refusal, in at most MAX_BODY_EXCERPT
        characters, or a note that it gave none this backend can read."""
        try:
            body = _json_of(resp)
        except ValueError:
            body = None
        if isinstance(body, dict):
            for field in ("detail", "error"):
                if isinstance(body.get(field), str) and body[field].strip():
                    return _excerpt(body[field])
        return "no reason this backend can read"

    @staticmethod
    def _engine_wrote(resp: requests.Response) -> bool:
        """Whether a 5xx is an answer the engine wrote. A 502 or 504 is a gateway's
        (the engine answers neither to a launch), and a body that is not a readable
        JSON object is not the engine's either: the launch may have reached it."""
        if resp.status_code in (502, 504):
            return False
        try:
            return isinstance(_json_of(resp), dict)
        except ValueError:
            return False

    # --------------------------------------------------
    # ENGINE ENDPOINTS
    # --------------------------------------------------

    def sign_assurance_receipt(self, receipt: dict) -> dict:
        """Ask the engine to sign an assurance receipt, returning a DSSE envelope.

        The engine holds the keys and this backend does not -- `assurance.receipt`
        has said so since it was written, and this is the call that makes the
        sentence true rather than an explanation of an absence.

        What comes back is an envelope whose signature is bound to the document
        kind, so it cannot be re-presented as an evidence pack. Verification is the
        auditor's job and is done offline against the engine's published keyring;
        this client does not verify, and a caller must not read the envelope's
        payload as though it had.

        Raises EngineError like every other call here, including when the engine
        has no key -- it answers 503 and says which. The caller's job is to report
        the receipt as UNSIGNED with that reason, never to drop the reason and
        serve a bare receipt that looks like a deliberate choice.
        """
        return self._post("/api/assurance/receipt/sign", {"receipt": receipt})

    def sign_exposure_receipt(self, receipt: dict) -> dict:
        """Ask the engine to sign a Financial Exposure Receipt
        (``mythos.financial-exposure-receipt/v1``), returning a DSSE envelope under
        the receipt's own payload type, signed by a key in the ``economics-receipt``
        role (``mythos_core.exposure_receipt``).

        The same path as :meth:`sign_assurance_receipt`: the engine holds the keys
        and this backend does not. athena-engine #88 serves the route, and validates
        the document with core before it signs: a document core refuses is a 400
        naming core's code, raised here as :class:`ExposureReceiptRefused` with that
        code, never as the signer being unavailable. Any other failure (a 503 for a
        role not configured, a connection failure, a timeout, an engine without the
        route) is an EngineError as from every route, and the receipt service records
        no receipt and says why (``signer_unavailable``). Nothing here is on a stop
        path."""
        path = "/api/economics/exposure-receipt/sign"
        resp = self._send_post(path, {"receipt": receipt})
        if resp.status_code == 400:
            refused = _document_refusal(resp)
            if refused is not None:
                raise ExposureReceiptRefused(
                    f"Engine refused the receipt ({refused[0]})", code=refused[0], reason=refused[1], status=400
                )
        if not (200 <= resp.status_code < 300):
            raise self._refused(resp)
        return self._read_json(resp, path)

    def sign_recovery_receipt(self, receipt: dict) -> dict:
        """Ask the engine to sign a recovery receipt (``mythos.recovery-receipt/v2``),
        returning a DSSE envelope under the receipt's own payload type, signed by a key
        in the ``recovery-receipt`` role (``mythos_core.recovery_receipt``).

        athena-engine #146's contract, the exposure route's shape: the request is
        ``{"receipt": <document>}`` and nothing else, presented with the
        recovery-receipt-signer key (:meth:`for_recovery_receipt_signing`; the route
        refuses any other key, 403). 200 is the envelope. The engine reads the document
        with the core before it signs; one the core refuses is a 400
        ``{"detail": {"code", "reason"}}`` with the core's code, raised here as
        :class:`RecoveryReceiptRefused`. A 503 ``signer_not_configured`` (no role key,
        no keyring, the sidecar down) is raised the same way with its status. A refusal
        that names no code, a connection failure and a timeout are an EngineError as
        from every route (``unreachable`` where nothing came back). One request, never
        retried here. Nothing here is on a stop path."""
        path = "/api/assurance/recovery-receipt/sign"
        resp = self._send_post(path, {"receipt": receipt})
        if not (200 <= resp.status_code < 300):
            refused = _document_refusal(resp)
            if refused is not None:
                raise RecoveryReceiptRefused(
                    f"Engine refused the recovery receipt ({refused[0]})",
                    code=refused[0], reason=refused[1], status=resp.status_code,
                )
            raise self._refused(resp)
        return self._read_json(resp, path)

    def health(self) -> dict:
        """The engine's own liveness answer, ``{"status": "ok"}`` by its contract
        (tests/test_engine_contract.py). Read by this backend's readiness route
        (config.readiness) alone: a read that starts, stops and changes nothing.

        Asked under :data:`HEALTH_TIMEOUT`, never ENGINE_TIMEOUT: a hung engine is a
        failed read (EngineError, unreachable, its cause a requests Timeout) inside
        the readiness bound, not a thread held for a scan's read timeout.

        And answered by :data:`HEALTH_DEADLINE_SECONDS` in all: an engine that drips
        its answer inside every read timeout is the same failed read at the deadline.
        The ask runs on a thread of its own (:data:`_HEALTH_ASK`, one at a time) and
        ends at the same deadline whichever part is dripped: the connect, status line
        and headers are sent under it as a whole (``total=``), and the body is read
        against it, so the ask closes its connection there and no thread is left
        reading a drip. While one ask is in flight, every other answers at once."""
        deadline = time.monotonic() + HEALTH_DEADLINE_SECONDS
        if not _HEALTH_ASK.acquire(blocking=False):
            why = "an earlier /health ask is still waiting on the engine"
            raise _no_health_answer(why) from requests.ReadTimeout(why)
        outcome: dict = {}
        answered = threading.Event()

        def ask():
            try:
                outcome["answer"] = self._health_answer(deadline)
            except BaseException as exc:  # noqa: BLE001 - handed back to health() below, never lost
                outcome["error"] = exc
            finally:
                _HEALTH_ASK.release()
                answered.set()

        try:
            threading.Thread(target=ask, name="engine /health", daemon=True).start()
        except RuntimeError as exc:
            _HEALTH_ASK.release()
            raise EngineError("Engine unreachable: the /health ask could not start",
                              kind=ENGINE_UNREACHABLE) from exc
        if not answered.wait(max(0.0, deadline - time.monotonic())):
            why = f"no whole answer to /health within {HEALTH_DEADLINE_SECONDS:g} s"
            raise _no_health_answer(why) from requests.ReadTimeout(why)
        if "error" in outcome:
            raise outcome["error"]
        return outcome["answer"]

    def understands(self) -> frozenset[str]:
        """What this engine says on ``/health`` that a caller may send it (``understands``):
        empty for one from before it said so. Asked right before a launch, under health()'s
        deadline and beside its one ask, so that a launch never makes the readiness read fail."""
        said = self._health_answer(time.monotonic() + HEALTH_DEADLINE_SECONDS).get("understands")
        return frozenset(one for one in said if isinstance(one, str)) if isinstance(said, list) else frozenset()

    def _health_answer(self, deadline: float) -> dict:
        """health()'s ask, on its own thread: the body read as it arrives, chunk by
        chunk, and no longer than ``deadline``."""
        path = "/health"
        late = f"no whole answer to /health within {HEALTH_DEADLINE_SECONDS:g} s"
        left = deadline - time.monotonic()
        if left <= 0:
            raise _no_health_answer(late) from requests.ReadTimeout(late)
        try:
            resp = self._send_get(path, timeout=HEALTH_TIMEOUT, stream=True, total=left)
        except EngineError as exc:
            if isinstance(exc.__cause__, outbound.TotalDeadlineExceeded):
                # The deadline passed before the headers were whole: the same failed
                # read health() itself reports at its deadline, in the same words.
                raise _no_health_answer(late) from requests.ReadTimeout(late)
            raise
        chunks = []
        size = 0
        with resp:
            try:
                while True:
                    if time.monotonic() >= deadline:
                        why = f"the /health answer was still arriving after {HEALTH_DEADLINE_SECONDS:g} s"
                        raise _no_health_answer(why) from requests.ReadTimeout(why)
                    chunk = resp.raw.read1(MAX_HEALTH_BODY, decode_content=True)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > MAX_HEALTH_BODY:
                        raise EngineError(
                            f"Engine answered /health with more than {MAX_HEALTH_BODY} bytes",
                            kind=ENGINE_UNREADABLE, status=resp.status_code,
                        )
                    chunks.append(chunk)
            except (_ReadTimeoutError, TimeoutError):
                why = "the /health answer stopped arriving within its read timeout"
                raise _no_health_answer(why) from requests.ReadTimeout(why)
            except (requests.RequestException, _Urllib3Error, OSError, ValueError) as exc:
                raise EngineError(
                    f"Engine unreachable: its /health answer could not be read ({type(exc).__name__})",
                    kind=ENGINE_UNREACHABLE,
                ) from exc
        # Read in full, as an answer that was not streamed is: the key withheld from
        # it (safety.outbound withholds it from every answer it reads itself).
        resp._content = outbound.withheld_body(b"".join(chunks), [self.headers["X-API-Key"]])
        resp._content_consumed = True
        if not (200 <= resp.status_code < 300):
            raise self._refused(resp)
        return self._read_json(resp, path)

    def assurance_keyring(self) -> dict:
        """The engine's published public keyring, for an auditor verifying offline.

        Proxied so an operator reading a signed receipt here can reach the keys
        without a second credential. It remains true that a keyring fetched
        alongside the artifact it checks proves less than one fetched out of band,
        and the engine's own response says so in its `caveat`; this passes that
        through rather than stripping it.
        """
        return self._get("/api/assurance/keyring")

    @_saying_no_login_of_its_target
    def run_scan(self, target: str, engagement_ref: str | None = None, *,
                 idempotency_key: str | None = None, resend: bool = False,
                 on_run=None, collect_seconds: float | None = None,
                 testing_window_ends_at: str | None = None, permissions: dict | None = None,
                 auth: dict | None = None, no_mark: bool = False, wrong_passwords: bool = False,
                 withheld: tuple = ()) -> dict:
        """
        Run a scan and return its findings.

        The engine runs a scan as a job now. It used to run inside this
        request, and a measured scan of a target answering in 0.4 seconds took
        eighty-one against a sixty second read timeout — so the ordinary case
        was that the engine tested a customer's live system and we recorded
        "engine unreachable". We submit, and then collect.

        How the answer is read (athena-engine #71, and engine main before it;
        tests/test_every_launch_answer_is_read_by_its_answer_field.py replays
        both, as the real engine sent them):

        * Which contract answered is read from ``answer`` alone. #71 marks every
          scan answer ``answer: "status"``; main sends none. Any other value is
          a shape this backend does not read: nothing is read from it, and the
          run it names is carried on the error so it can still be stopped.
        * Only a 200 is the run's end. A 202 is never "done", whatever ``state``
          it names: the engine reads the state after it hands the run to its
          pool, so a scan that finished in between is answered 202
          ``state: "completed"`` with no result in it. It is collected from
          ``/api/scans/{run_id}`` like any other.
        * A finished run is read by its state. Only ``completed`` is findings; a
          run that ended ``aborted`` (stopped) or ``failed`` is that, and never a
          scan that completed with nothing found.
        * A 500 that is a status naming a run is the engine failing AFTER it
          registered that run. ``state: null``: its work started, it is
          scanning, stoppable by that id, and records its own end -- it is
          collected, and if it cannot be collected it is still running, with
          its id. ``state: "failed"``: its work never started; nothing was sent
          to the target and there is nothing to stop.
        * 503 (the launch was not admitted) and 429 (the pool was full) started
          nothing, and are the refusals they always were.

        A launch whose answer was lost (P3.8, athena-engine #77). The launch is sent
        with ``idempotency_key`` -- the scan's own, one per scan record
        (``PentestScan.launch_key``) -- in ``Idempotency-Key``. When no answer the
        engine wrote comes back -- the connection broke after the request went out,
        the read timed out, a gateway answered 502 or 504, a 5xx carried nothing
        readable -- the request may have reached the engine and started a run: that
        is :class:`LaunchOutcomeUnknown`, never a failure. Only a connection that was
        never made is ``ENGINE_UNREACHABLE``: certainly not sent.

        ``resend=True`` sends that launch again, unchanged, to learn what became of
        it. The engine answers the same key and request with the FIRST launch's
        answer, marked ``Idempotent-Replayed: true``, and starts nothing: the run it
        names is adopted and read from its record as it stands now. A 409 or 422
        carrying #77's ``idempotency`` record -- the key held with no answer recorded,
        or for another request -- names no run, and the outcome stays unknown. So does
        a resend refused before the engine read its key (#77 admits first: a paused
        engine, a withdrawn scope) and one that never reached the engine: neither says
        anything about the first send. A resend the engine had no record of is
        answered as a new launch: that run is the scan's first and only one.

        ``on_run(run_id)`` is called as soon as the engine names a run that may still
        be going, before it is collected, so the caller can keep the id where a Stop
        finds it.

        ``collect_seconds`` bounds how long the run is waited for in all: the engine is
        asked to hold the launch inline for at most that long (never more than
        ``SCAN_INLINE_WAIT_SECONDS``), and the run is then collected for the rest of
        it (:meth:`collect_scan`). ``None`` is the default budget, ``SCAN_COLLECT_SECONDS``.
        ``0`` asks for no inline wait and one read of the run: a launch answers as soon
        as the engine names the run, and the scan is collected later
        (``POST /api/pentest/scans/<uuid>/collect/``).

        ``testing_window_ends_at``, an instant in ISO 8601: the engine ends the run then by
        itself. One that does not know the field ignores it. It is part of the launch the
        engine compares a ``resend`` with, so a resend passes the first one's.

        ``permissions``: the signed set of this launch, whose launch id is ``idempotency_key``
        (assurance.scan_permissions.signing), sent only to an engine that says it understands
        one. ``auth``, ``no_mark`` and ``wrong_passwords`` are what the launch asks for under it:
        the engine's sign-in block, no mark, and the check that can lock accounts.

        No error this raises says the login ``target`` carries, or one of ``withheld``: the
        values of ``auth`` (``_saying_no_login_of_its_target``).
        """
        inline_wait = SCAN_INLINE_WAIT_SECONDS
        if collect_seconds is not None:
            inline_wait = min(float(collect_seconds), SCAN_INLINE_WAIT_SECONDS)
        payload = {"target": target, "wait_seconds": inline_wait}
        if engagement_ref:
            payload["engagement_ref"] = engagement_ref
        if testing_window_ends_at:
            payload["testing_window_ends_at"] = testing_window_ends_at
        if permissions is not None:
            payload["permissions"] = permissions
        if auth is not None:
            payload["auth"] = auth
        if no_mark:
            payload["scan_marker"] = False
        if wrong_passwords:
            payload["login_lockout_check"] = True

        try:
            resp = self._send_post(
                "/api/scan", payload,
                headers={IDEMPOTENCY_HEADER: idempotency_key} if idempotency_key else None,
                logins=outbound.logins_in(target),
            )
        except EngineError as exc:
            cause = exc.__cause__
            if resend:
                said = (f"The launch was sent again to learn what became of it, and that send "
                        f"failed ({cause.__class__.__name__}), so whether the first send started a "
                        f"run is still unknown.")
                raise LaunchOutcomeUnknown(said, told=said) from cause
            if _never_reached_the_engine(cause):
                raise EngineError(
                    str(exc), kind=ENGINE_UNREACHABLE,
                    told=f"Engine unreachable: the connection was never made ({cause.__class__.__name__}), "
                         f"so nothing was sent and nothing was started.",
                ) from cause
            said = (f"The launch was sent and no answer came back ({cause.__class__.__name__}): it "
                    f"may have reached the engine, which may have started a run.")
            raise LaunchOutcomeUnknown(said, told=said) from cause

        held = self._key_held(resp)
        if held is not None:
            raise LaunchOutcomeUnknown(held, status=resp.status_code, told=held)
        if 300 <= resp.status_code < 400:
            # A redirect that stays on the engine's host was followed (safety.outbound);
            # this one was not -- another host, a downgrade, a POST turned into a GET,
            # one hop too many -- and whatever answered may have passed the launch on.
            said = (f"The launch was answered {resp.status_code}, a redirect, which is not "
                    f"followed: it may have reached the engine, which may have started a run.")
            raise LaunchOutcomeUnknown(said, status=resp.status_code, told=said)
        if resp.status_code >= 500 and _header_run_id(resp) is None and not self._engine_wrote(resp):
            said = (f"The launch was answered {resp.status_code} with nothing the engine wrote: it "
                    f"may have reached the engine, which may have started a run.")
            raise LaunchOutcomeUnknown(said, status=resp.status_code, told=said)
        if resend and not (200 <= resp.status_code < 300) and _header_run_id(resp) is None \
                and _body_run_id(resp) is None:
            raise LaunchOutcomeUnknown(
                f"The launch was sent again and the engine refused that send before it read "
                f"the key ({resp.status_code}: {self._said(resp)}). That says nothing about the "
                f"first send, so whether it started a run is still unknown.",
                status=resp.status_code,
                told=f"The launch was sent again and the engine refused that send before it read "
                     f"the key ({_refusal(resp)}). That says nothing about the first send, so "
                     f"whether it started a run is still unknown.",
            )

        replayed = (resp.headers or {}).get(REPLAYED_HEADER) == "true"
        if replayed and 200 <= resp.status_code < 300:
            first_run = _body_run_id(resp) or _header_run_id(resp)
            if first_run is not None:
                # The FIRST launch's answer, as it was given, naming its run; one past
                # the engine's size bound is not whole. The run is read as it stands.
                return self._collect(first_run, on_run, collect_seconds)

        if resp.status_code == 500:
            named = self._status_answer(resp)
            run_id = _run_id_of(named.get("run_id")) if named else None
            if run_id is None and _header_run_id(resp) is not None:
                # A 500 whose body names no run -- a proxy replaced it with its own
                # page, or #71's status lost its `run_id` -- that still carries #71's
                # X-Run-Id: a run was registered, and whether its work started is
                # unknown. Collected like a 500 whose state is null: read, it says how
                # it ended; unreadable, it is still running, with its id.
                return self._collect(_header_run_id(resp), on_run, collect_seconds)
            if run_id is not None:
                if named.get("state") == RUN_FAILED:
                    raise EngineError(
                        f"The engine failed before the scan's work started "
                        f"(run {run_id}): {named.get('error') or 'no error given'}. "
                        f"Nothing was sent to the target.",
                        kind=ENGINE_REFUSED,
                        status=resp.status_code,
                        told=f"The engine failed before the scan's work started (run {run_id}"
                             f"{_named_type(named.get('error'))}). Nothing was sent to the target.",
                    )
                # Its work started: it is scanning the customer, and this id is
                # the only handle on it.
                return self._collect(run_id, on_run, collect_seconds)

        if not (200 <= resp.status_code < 300):
            if _header_run_id(resp) is not None and _body_run_id(resp) is None:
                # Any other refusal whose body names no run -- a 502 proxy page --
                # while the engine's X-Run-Id names one: the engine registered that
                # run, and nothing here says it did not start. Collected by that id.
                return self._collect(_header_run_id(resp), on_run, collect_seconds)
            raise self._refused(resp)

        try:
            accepted = self._read_json(resp, "/api/scan")
        except EngineError as exc:
            if _header_run_id(resp) is not None:
                # The engine took the scan and named its run, and the body saying
                # so cannot be read: not a failed scan -- it may be scanning now.
                raise self._unread(resp.status_code, _header_run_id(resp), str(exc)) from exc
            raise
        run_id = _run_id_of(accepted.get("run_id"))
        if run_id is None and _header_run_id(resp) is not None:
            # The body names no run and the engine's X-Run-Id does: a #71 202 or
            # status whose `run_id` was lost, or a proxy's own JSON on a 200 (read as
            # an old engine's synchronous result, it recorded "upstream reset" as a
            # completed scan). Collected by the header's id: read, the run says how
            # it ended; unreadable, it is still running, with its id.
            return self._collect(_header_run_id(resp), on_run, collect_seconds)

        if ANSWER_FIELD in accepted and accepted[ANSWER_FIELD] != ANSWER_STATUS:
            said = f"HTTP {resp.status_code} with answer {accepted[ANSWER_FIELD]!r}"
            if run_id is not None:
                # It names a run: whatever else it is, that run may be scanning the
                # customer. Kept pending with its id -- recorded FAILED, the scan
                # read as over while the engine may still be running it.
                raise self._unread(resp.status_code, run_id, said)
            raise EngineError(
                f"The engine answered a shape this backend does not read: {said} to a scan "
                f"start. Nothing was read from it.",
                kind=ENGINE_UNREADABLE,
                status=resp.status_code,
            )

        if resp.status_code == 200:
            if accepted.get("done") is True:
                if ANSWER_FIELD not in accepted:
                    if "state" not in accepted and accepted.get("result") is not None:
                        # An engine older than the run registry: done, and its result.
                        return accepted["result"]
                elif accepted.get("state") not in _RUN_ENDS:
                    # A #71 status is read by its `answer`, and it says how the run
                    # ended in `state`. With no end state it says nothing about the
                    # run -- never an old engine's result, whatever it carries: a
                    # stopped scan whose `state` was lost read as COMPLETED, clean.
                    if run_id is not None:
                        raise self._unread(
                            resp.status_code, run_id, f"a finished status with no end state ({accepted.get('state')!r})"
                        )
                    said = ("The engine answered a scan start with a finished status that names "
                            "neither its run nor how it ended. Nothing was read from it.")
                    raise EngineError(said, kind=ENGINE_UNREADABLE, status=resp.status_code, told=said)
                return self._finished_scan(accepted, run_id)
            if run_id is None:
                if ANSWER_FIELD in accepted:
                    said = ("The engine answered a scan start with a status that names no "
                            "run, so there is nothing to collect. Nothing was read from it.")
                    raise EngineError(said, kind=ENGINE_UNREADABLE, status=resp.status_code, told=said)
                # An older engine that still answers synchronously.
                return accepted
            return self._collect(run_id, on_run, collect_seconds)

        # A 202 (or any other 2xx): the run is not over, whatever state it names.
        if run_id is None:
            said = (f"The engine accepted the scan (HTTP {resp.status_code}) without naming "
                    f"a run, so there is nothing to collect. Nothing was read from it.")
            raise EngineError(said, kind=ENGINE_UNREADABLE, status=resp.status_code, told=said)
        return self._collect(run_id, on_run, collect_seconds)

    @staticmethod
    def _unread(http_status: int | None, run_id: str, said: str) -> "ScanUncollected":
        """An answer about run ``run_id`` that this backend cannot read: the run is
        read as still running, with its id -- never as a failed scan -- because the
        answer says nothing about whether it ended."""
        kept = (f" about scan run {run_id}. Nothing was read from it: the scan may still be running, "
                f"is stopped by that id, and can be collected later.")
        answered = f" (HTTP {http_status})" if http_status is not None else ""
        return ScanUncollected(
            f"The engine answered a shape this backend does not read ({said}){kept}",
            run_id=run_id,
            told=f"The engine answered a shape this backend does not read{answered}{kept}",
        )

    @classmethod
    def _finished_scan(cls, status: dict, run_id: str | None) -> dict:
        """The findings of a run that has ended, or the error that it ended some other way.

        Only ``completed`` is a result. A stopped scan's result is whatever it
        had when it stopped -- often nothing -- and reading it as findings would
        record a scan an operator stopped as one that completed and found
        nothing. A run said to be done with no end state this backend reads is not
        known to have ended: it is still running, with its id.
        """
        state = status.get("state")
        if state not in _RUN_ENDS and run_id is not None:
            raise cls._unread(None, run_id, f"done, with state {state!r}")
        if state == RUN_COMPLETED:
            return status.get("result") or {}
        result = status.get("result") if isinstance(status.get("result"), dict) else {}
        reason = status.get("reason")
        raise EngineError(
            f"Scan {state}: "
            f"{reason or result.get('error') or 'no reason given'}",
            kind=ENGINE_RUN_FAILED,
            run_id=run_id,
            told=(
                # Why a run was stopped is the words of whoever stopped it.
                f"Scan aborted: {_excerpt(reason) if isinstance(reason, str) and reason else 'no reason given'}"
                if state == RUN_ABORTED else
                f"Scan failed on the engine{_named_type(status.get('error') or reason or result.get('error'))}. "
                f"The engine's own log says why."
            ),
            ended_with=result if state == RUN_ABORTED else None,
            reason=reason if state == RUN_ABORTED and isinstance(reason, str) else None,
        )

    def collect_scan(self, run_id: str, *, collect_seconds: float | None = None) -> dict:
        """
        Wait for a scan the engine is running, and return its findings.

        Raises ScanStillRunning, carrying the id, if we give up first: the
        scan is still going, and the caller needs the id to record that and
        collect it later. Raises ScanUncollected -- a ScanStillRunning -- when
        the engine cannot be read about the run: that is not news that the run
        ended, and the id is kept all the same.

        ``collect_seconds`` is how long to keep collecting, ``SCAN_COLLECT_SECONDS``
        when None. ``0`` is exactly one read of the run: done, it is returned as
        it ended; not done, ScanStillRunning at once. Every read is bounded by
        ``ENGINE_TIMEOUT``, whatever the budget.
        """
        budget = SCAN_COLLECT_SECONDS if collect_seconds is None else max(0.0, float(collect_seconds))
        deadline = time.monotonic() + budget

        while True:
            status = self.read_scan_run(run_id)

            if status.get("done") is True:
                return self._finished_scan(status, run_id)

            if time.monotonic() >= deadline:
                said = f"The engine is still running this scan after {budget:.0f}s; it can be collected later."
                raise ScanStillRunning(said, run_id=run_id, told=said)

            time.sleep(SCAN_POLL_SECONDS)

    def read_scan_run(self, run_id: str) -> dict:
        """One bounded read of run ``run_id``: its record as the engine wrote it
        (``GET /api/scans/{run_id}``: ``done`` says whether it ended, ``state`` how --
        :data:`_RUN_ENDS` -- and ``result`` what it had). One request, bounded by
        ``ENGINE_TIMEOUT``, whatever the run is doing; it waits for nothing and sends no
        launch. :meth:`collect_scan` polls it; the collect of a scan whose run outlasted
        its launch (``pentest.views.collect_scan_record``) reads it once.

        Raises EngineError ``refused`` (status 404, the run id carried) when the engine
        itself says it has no such run (:data:`NO_SUCH_RUN`): definite, and nothing to
        collect or to stop. Raises ScanUncollected when the engine cannot be read about
        the run -- unreachable, any other status, a body this backend cannot read, or a
        404 something else wrote (a gateway's page says nothing about the run; only the
        engine's own 404 does, as on a stop): none of that is news that the run ended,
        and the id is kept all the same.
        """
        path = f"/api/scans/{run_id}"
        resp = self._send_get_or_uncollected(path, run_id)

        if resp.status_code == 404:
            try:
                said = _json_of(resp)
            except ValueError:
                said = None
            if isinstance(said, dict) and said.get("detail") == NO_SUCH_RUN:
                # The engine has no such run: definite, and nothing to stop.
                said = f"The engine has no scan run {run_id}."
                raise EngineError(said, kind=ENGINE_REFUSED, status=resp.status_code, run_id=run_id, told=said)
            said = (f"A 404 the engine did not write was answered when asked about scan run "
                    f"{run_id}; the scan may still be running, and can be collected later")
            raise ScanUncollected(f"{said}: {_excerpt(resp.text)}", run_id=run_id, told=f"{said}.")
        if not (200 <= resp.status_code < 300):
            said = (f"The engine answered {resp.status_code} when asked about scan run "
                    f"{run_id}; the scan may still be running, and can be collected later")
            raise ScanUncollected(f"{said}: {_excerpt(resp.text)}", run_id=run_id, told=f"{said}.")
        try:
            return self._read_json(resp, path)
        except EngineError as exc:
            said = (f"The engine's answer about scan run {run_id} could not be read; the "
                    f"scan may still be running, and can be collected later")
            raise ScanUncollected(f"{said}: {exc}", run_id=run_id, told=f"{said}.") from exc

    def _send_get_or_uncollected(self, path: str, run_id: str) -> requests.Response:
        try:
            return self._send_get(path)
        except EngineError as exc:
            said = (f"The engine could not be reached about scan run {run_id}{_type_of(exc)}; the scan "
                    f"may still be running, and can be collected later")
            raise ScanUncollected(f"{said}: {exc}", run_id=run_id, told=f"{said}.") from exc

    def abort_scan(self, run_id: str, reason: str | None = None) -> dict:
        """Stop exactly one run: ``POST /api/scans/{run_id}/abort``.

        One scan's Stop stops that scan's run and nothing else: never
        ``/api/scans/abort-all``. It carries no Idempotency-Key -- a stop is
        processed every time it is sent (athena-engine #77 never reads one on a stop
        route) -- and the engine's answer is read like the stop lane's other reads,
        at most ``MAX_STOP_LANE_BODY``.

        Returns ``{"run_id", "state", "said", "stopped", "accepted_at", "detail"}``.
        ``said`` is what the engine said: :data:`STOP_IN_FORCE` (``stopped`` is True; the
        work ends at its next check, so the run may not have ended), or that nothing was
        left to stop (``stopped`` is False): :data:`STOP_NOT_RUNNING` or
        :data:`STOP_NO_SUCH_RUN`. ``accepted_at`` is the instant the engine says it took
        the stop into force, by its own clock, or None where it states none.

        Raises :class:`StopNotInForceYet` when the engine has the stop and it is not in
        force yet, and EngineError when it could not be reached or did not say which.
        Either way the stop is still owed."""
        path = f"/api/scans/{quote(run_id, safe='')}/abort"
        resp = self._send_post(path, {"reason": reason} if reason else {})
        if resp.status_code == 404:
            # Only the engine's own answer says there is no such run. A 404 anything
            # else wrote -- a gateway's page -- says nothing about the run: still owed.
            try:
                said = _json_of(resp, max_body=MAX_STOP_LANE_BODY)
            except ValueError:
                said = None
            if isinstance(said, dict) and said.get("detail") == "No such scan run":
                # Another tenant's run is answered so too, so it is not said that none runs.
                return {"run_id": run_id, "state": None, "said": STOP_NO_SUCH_RUN, "stopped": False,
                        "accepted_at": None,
                        "detail": f"The engine says it has no run {run_id}, and stopped nothing."}
        if not (200 <= resp.status_code < 300):
            raise self._refused(resp)
        body = self._read_json(resp, path, max_body=MAX_STOP_LANE_BODY)
        state = body.get("state") if isinstance(body.get("state"), str) else None
        if body.get("detail") == "not running":
            return {"run_id": run_id, "state": state, "said": STOP_NOT_RUNNING, "stopped": False,
                    "accepted_at": None,
                    "detail": f"Run {run_id} had already ended (state {state!r}): nothing was "
                              f"left to stop."}
        accepted_at = _stop_accepted_at(resp)
        if body.get("recorded") is False and not _stop_is_in_force(resp, state, accepted_at):
            raise StopNotInForceYet(run_id, _why_not_in_force(resp), status=resp.status_code)
        # #71 and later say `recorded`; engine main says only the reason.
        if isinstance(body.get("recorded"), bool) or (
            "recorded" not in body and isinstance(body.get("reason"), str)
        ):
            return {"run_id": run_id, "state": state, "said": STOP_IN_FORCE, "stopped": True,
                    "accepted_at": accepted_at,
                    "detail": _in_force_detail(run_id, state, accepted_at,
                                               recorded=body.get("recorded") is not False)}
        raise EngineError(
            f"The engine answered the stop of run {run_id} (HTTP {resp.status_code}) in a shape "
            f"this backend does not read, so it is not known to have landed.",
            kind=ENGINE_UNREADABLE,
            status=resp.status_code,
            run_id=run_id,
        )

    def abort_engagement(self, engagement_ref: str, reason: str) -> dict:
        """Stop everything the engine runs for one engagement: ``POST /api/engagements/abort``,
        which reaches each queued and running run started under that reference, whoever
        started it, and nothing started later. Sent and read as :meth:`abort_scan` is.

        Returns ``{"known", "stopping", "detail"}``. ``known`` False: the engine does not have
        this route, by its own 404 or 405, and stopped nothing. ``stopping``: the runs it
        named, none where there were none.

        Raises EngineError for anything else, one it has not recorded yet among them: the
        Stop is still owed."""
        path = "/api/engagements/abort"
        resp = self._send_post(path, {"engagement_ref": engagement_ref, "reason": reason})
        if resp.status_code in (404, 405):
            # Only the engine's own words say so. A gateway's page says nothing about it.
            try:
                said = _json_of(resp, max_body=MAX_STOP_LANE_BODY)
            except ValueError:
                said = None
            if isinstance(said, dict) and said.get("detail") in ("Not Found", "Method Not Allowed"):
                return {"known": False, "stopping": [], "detail": (
                    "This engine does not have a stop for an engagement as a whole, so nothing it runs for this one was "
                    "stopped by it. The scans this service launched are stopped one by one. Retests are not.")}
        if not (200 <= resp.status_code < 300):
            raise self._refused(resp)
        body = self._read_json(resp, path, max_body=MAX_STOP_LANE_BODY)
        stopping = body.get("stopping")
        if body.get("recorded") is not True or not isinstance(stopping, list) or body.get("engagement_ref") != engagement_ref:
            raise EngineError(
                f"The engine has not said that the stop of engagement {engagement_ref} is recorded (HTTP "
                f"{resp.status_code}), so it is sent again.",
                kind=ENGINE_UNREADABLE, status=resp.status_code,
            )
        count = len(stopping)
        return {"known": True, "stopping": stopping, "detail": (
            f"The engine has it in force: {count} run{'' if count == 1 else 's'} of this engagement "
            f"{'was' if count == 1 else 'were'} going on and {'is' if count == 1 else 'are'} stopped by it.")}

    def lookup_launch(self, key: str) -> dict:
        """What came of the launch sent with ``key``: ``POST /api/scans/launch-lookup``.

        It starts nothing: the engine reads its launch records, and where no launch
        used the key it refuses one that arrives with it later. The key goes in the
        body, never in an Idempotency-Key header. Sent as a stop is
        (:meth:`abort_scan`): the operator key, one request, and at most
        ``MAX_STOP_LANE_BODY`` of the answer read; but its answer is waited for at most
        :data:`LOOKUP_READ_SECONDS`.

        Returns ``{"state", "run_id", "other_run_ids", "launch_status", "detail"}``.
        ``state`` is one of :data:`LAUNCH_STATES`; ``run_id`` is the run to stop when it
        is ``run``, and ``other_run_ids`` any more the engine named for the same key;
        ``launch_status`` is the HTTP status a launch that started no run was answered,
        where the engine gave it; ``detail`` is the engine's own sentence, bounded.

        Raises :class:`LaunchNotLookedUp` for anything else -- no answer, any status
        but 200, a body the engine did not mark as a lookup of this key, a state this
        backend does not know, a run with no id -- so nothing but the engine's own
        answer can settle a Stop."""
        path = "/api/scans/launch-lookup"
        try:
            connect, read = ENGINE_TIMEOUT
            resp = self._send_post(path, {"idempotency_key": key},
                                   timeout=(connect, min(read, LOOKUP_READ_SECONDS)))
            if resp.status_code != 200:
                raise self._refused(resp)
            body = self._read_json(resp, path, max_body=MAX_STOP_LANE_BODY)
        except EngineError as exc:
            raise LaunchNotLookedUp(str(exc), kind=exc.kind, status=exc.status) from exc
        state = body.get("state")
        run_id = _run_id_of(body.get("run_id"))
        if (
            body.get(ANSWER_FIELD) != ANSWER_LAUNCH_LOOKUP
            or body.get("idempotency_key") != key
            or state not in LAUNCH_STATES
            or (state == LAUNCH_RUN and run_id is None)
        ):
            raise LaunchNotLookedUp(
                "The engine's answer to a launch lookup is not one this backend reads, so what "
                "came of the launch is still unknown.",
                kind=ENGINE_UNREADABLE,
                status=resp.status_code,
            )
        named = body.get("run_ids") if isinstance(body.get("run_ids"), list) else []
        others = [other for other in dict.fromkeys(map(_run_id_of, named)) if other not in (None, run_id)]
        status, detail = body.get("launch_status"), body.get("detail")
        return {
            "state": state,
            "run_id": run_id if state == LAUNCH_RUN else None,
            "other_run_ids": others if state == LAUNCH_RUN else [],
            "launch_status": status if isinstance(status, int) and not isinstance(status, bool) else None,
            "detail": _excerpt(detail.strip()) if isinstance(detail, str) else "",
        }

    def run_llm_scan(self, payload: dict) -> dict:
        """
        Run an LLM Target Red Team scan (multi-turn).
        Payload example:
          {
            "target_name": "Client LLM",
            "adapter": "openai_style",
            "base_url": "https://client-proxy/v1/chat/completions",
            "model": "gpt-4.1-mini",
            "attacks": ["metaprompt_extraction","direct_prompt_injection","crescendosafe"],
            "max_turns": 8
          }
        """
        base_url = payload.get("base_url") if isinstance(payload, dict) else None
        return self._post("/api/llm-scan", payload, logins=outbound.logins_in(base_url))

    def serves_llm_scans(self) -> bool:
        """Whether this engine has the route :meth:`run_llm_scan` posts to. Athena-Engine has
        none since the tests of an assistant moved to Achilles, and every such launch was
        recorded here as a scan the engine had failed.

        Asked with a GET, which launches nothing on any engine: one that has the route answers
        that it takes a POST only, one that has not answers 404. An engine that cannot be asked
        raises, as every read of it does."""
        return self._send_get("/api/llm-scan").status_code != 404

    def classify_cve(self, text: str) -> dict:
        return self._post("/api/classify-cve", {"text": text})

    def defend_log_text(self, text: str) -> dict:
        """
        Send raw log text to the engine defender for analysis.
        """
        return self._post("/api/defend-log/text", {"text": text})

    def defend_log_file(self, file_bytes: bytes, filename: str) -> dict:
        """
        Send a log file to the engine defender for analysis.
        """
        files = {
            "file": (filename, file_bytes),
        }

        try:
            resp = outbound.post(
                f"{self.base_url}/api/defend-log/file",
                headers={"X-API-Key": self.headers["X-API-Key"]},
                files=files,
                timeout=30,
                engine=True,
            )
        except requests.RequestException as e:
            raise EngineError(f"Engine unreachable: {e}", kind=ENGINE_UNREACHABLE) from e

        if not (200 <= resp.status_code < 300):
            raise EngineError(
                f"Engine error {resp.status_code}: {_excerpt(resp.text)}",
                kind=ENGINE_REFUSED,
                status=resp.status_code,
            )

        return self._read_json(resp, "/api/defend-log/file")

    # --------------------------------------------------
    # GOVERNANCE
    #
    # Six subsystems the engine grew -- the assurance tuple and change gate,
    # the authorization-to-effect ledger, the extension lifecycle gate, the
    # decision twin and remediation replay, route attestation, and the
    # incident evidence pack -- had no caller here at all. A grep of this
    # repository for "assurance", "/api/extensions", "/api/authority" and
    # "/api/evidence" returned nothing, so the change gate was consulted only
    # by its own HTTP route and its own tests. extensions/gate.py names the
    # realistic failure as "the engine ran for a week with a changed scanner
    # and nobody read the endpoint"; that was not a risk, it was the shipped
    # configuration.
    # --------------------------------------------------

    def assurance_check(self, deployment_id: str, components: dict,
                        tenant_id: str | None = None) -> dict:
        """Is the engine that is running still the one that was approved?

        Answers 200 with a verdict rather than a status code, so read
        `verdict`, not the HTTP result. The engine adds the measured half --
        the extension inventory, the egress allowlist as actually configured,
        and whether the other controls are switched on -- from its own
        process; it cannot be sent from here, which is the point.
        """
        payload = {"deployment_id": deployment_id, "components": components}
        if tenant_id:
            payload["tenant_id"] = tenant_id
        return self._post("/api/assurance/check", payload)

    def assurance_approve(self, deployment_id: str, components: dict,
                          approved_by: str | None = None, note: str | None = None,
                          tenant_id: str | None = None) -> dict:
        """Record what this deployment looks like at the moment it is approved."""
        payload = {"deployment_id": deployment_id, "components": components}
        if approved_by:
            payload["approved_by"] = approved_by
        if note:
            payload["note"] = note
        if tenant_id:
            payload["tenant_id"] = tenant_id
        return self._post("/api/assurance/approvals", payload)

    def assurance_measured(self) -> dict:
        """What the engine measures about itself, right now."""
        return self._get("/api/assurance/measured")

    def extension_review(self) -> dict:
        """Whether every loaded extension is the one that was approved."""
        return self._get("/api/extensions")

    def failsafe_state(self) -> dict:
        """The engine's live failsafe (governor) state, read from the engine
        itself: {enabled, engine_id, state, start_up}, where state is running /
        paused / stood_down / terminated, or null when the failsafe is disabled there.
        ``start_up`` ({held, waiting, ...}) says whether the engine holds itself, and
        so takes no work, whatever ``state`` reads; engines before it send none.
        The control plane surfaces this so the operator console shows what the
        engine is actually doing rather than what was last commanded.

        A stop-lane read (the failsafe state view, safety.stops): an answer longer
        than :data:`MAX_STOP_LANE_BODY` is unreadable, never scanned or parsed."""
        return self._get("/api/failsafe/state", max_body=MAX_STOP_LANE_BODY)

    def unattributed_effects(self, limit: int = 100) -> dict:
        """Effects the engine caused with no authority in force.

        The audit query. Anything in it names a code path that reached the
        network without one.
        """
        return self._get(f"/api/authority/unattributed?limit={limit}")

    def attestation_check(self, name: str, url: str, tenant_id: str | None = None) -> dict:
        """Measure a route now and compare it against its baseline."""
        payload = {"name": name, "url": url}
        if tenant_id:
            payload["tenant_id"] = tenant_id
        return self._post("/api/attestation/check", payload, logins=outbound.logins_in(url))

    def retest_finding(self, twin_id: int, engagement_ref: str,
                       scope: list | None = None, tenant_id: str | None = None) -> dict:
        """Is a finding still there? The engine's answer, read -- see :func:`read_retest_answer`.

        `engagement_ref` is required by the engine: a retest reaches the
        customer's system, and the authority for that has to be named now
        rather than inherited from the decision being retested.

        No ``wait_seconds`` is sent: engine main refuses the field (422) before
        it starts anything, and athena-engine #71 then waits up to its own cap
        and answers 202 with the run's status past it, which is read as a run
        still going -- collect it with :meth:`retest_status`.
        """
        payload = {"twin_id": twin_id, "engagement_ref": engagement_ref}
        if scope:
            payload["scope"] = scope
        if tenant_id:
            payload["tenant_id"] = tenant_id
        resp = self._send_post("/api/remediation/retest", payload)
        return read_retest_answer(self, resp)

    def retest_status(self, run_id: str) -> dict:
        """Where a retest the engine answered 202 (or a 500 that named it) is now.

        Read from ``/api/scans/{run_id}``, the ``status_url`` #71 answers with,
        built here from the run id rather than followed. See
        :func:`read_retest_run`.
        """
        path = f"/api/scans/{run_id}"
        resp = self._send_get(path)
        if not (200 <= resp.status_code < 300):
            raise EngineError(
                f"The engine answered {resp.status_code} when asked about retest run "
                f"{run_id}: {_excerpt(resp.text)}",
                kind=ENGINE_REFUSED,
                status=resp.status_code,
                run_id=run_id,
            )
        return read_retest_run(self._read_json(resp, path), run_id)

    def decision_twins(self, run_id: str, finding_type: str | None = None,
                       tenant_id: str | None = None) -> list[dict]:
        """The decision twins the engine kept under scan run ``run_id``: ``GET
        /api/decisions?run_id=`` (athena-engine ``api/server.py list_decisions``), each
        ``{id, tenant, run_id, target, finding_type, inputs, decision, inventory_digest,
        captured_at}``, newest first, at most the engine's own page.

        A read that starts and stops nothing. A retest check (``assurance.retest_checks``)
        reads it to hold the twin a verdict names to the scan run it was captured under:
        a twin's ``run_id`` is the SCAN run this backend recorded, which is how the
        verdict is told to a finding of this record. The answer's ``decisions`` list, or an
        ``unreadable`` EngineError when the body is not that shape.
        """
        query = {"run_id": run_id}
        if finding_type:
            query["finding_type"] = finding_type
        if tenant_id:
            query["tenant_id"] = tenant_id
        body = self._get(f"/api/decisions?{urlencode(query)}")
        twins = body.get("decisions") if isinstance(body, dict) else None
        if not isinstance(twins, list):
            raise EngineError(
                "The engine answered the decisions listing in a shape this backend does not read: "
                "no `decisions` list. Nothing was read from it.",
                kind=ENGINE_UNREADABLE, status=200,
            )
        return twins

    def evidence_pack(self, reason: str, since: str | None = None, until: str | None = None,
                      run_id: str | None = None, engagement_ref: str | None = None,
                      target: str | None = None, tenant_id: str | None = None,
                      only_run: str | None = None) -> dict:
        """Assemble a signed incident evidence pack.

        `since` and `until` must be ISO 8601 instants. The engine refuses a
        bound it cannot read rather than silently treating it as no bound,
        which would produce a pack claiming a narrow window over everything
        the tenant ever produced.
        """
        payload = {"reason": reason}
        for key, value in (("since", since), ("until", until), ("run_id", run_id),
                           ("engagement_ref", engagement_ref), ("target", target),
                           ("tenant_id", tenant_id), ("only_run", only_run)):
            if value:
                payload[key] = value
        return self._post("/api/evidence/pack", payload, logins=outbound.logins_in(target))


# --------------------------------------------------
# READING A RETEST
#
# A retest is a full scan of the customer's target, and athena-engine #71 made
# it a run like any other: registered before anything is sent, stoppable by its
# `run_id`, and answered in exactly two shapes told apart by `answer`. Engine
# main answers a verdict synchronously, with no `answer`, and its `run_id` is the
# scan record id -- not an id any stop names. Both are read here, into one
# reading, so no caller ever reads a raw body and guesses:
#
#   {"answer": "verdict", "verdict", "detail", "check", "scan_record_id",
#    "run_id", "stop_id", "state", "stopped_after_recording", "body"}
#   {"answer": "status", "phase", "run_id", "stop_id", "state", "reason",
#    "error", "http_status", "body"}
#
# `stop_id` is set only while the run may still be going: it is what a Stop
# names. `phase` is one of RETEST_PHASES. A retest that was stopped after its
# check was filed is a verdict -- the check is on the engine's chain and true --
# with `stopped_after_recording` naming the stop; never "nothing was filed", and
# never a plain verdict either.
# --------------------------------------------------

#: The run may still be going: it is stoppable by `stop_id`, and collected with
#: `CyberEngineClient.retest_status`.
RETEST_RUNNING = "running"
#: Stopped before it filed anything: no verdict, no check.
RETEST_STOPPED = "stopped"
#: Failed. `started` says whether any of its work began.
RETEST_FAILED = "failed"
#: Refused before any work started (a full pool): nothing to stop.
RETEST_REFUSED = "refused"
#: Ended without a verdict, for a reason the engine did not name.
RETEST_ENDED = "ended_without_verdict"

RETEST_PHASES = (RETEST_RUNNING, RETEST_STOPPED, RETEST_FAILED, RETEST_REFUSED, RETEST_ENDED)


def _retest_verdict(body: dict, *, scan_record_id, run_id, stop_id, state,
                    stopped_after_recording) -> dict:
    return {
        "answer": ANSWER_VERDICT,
        "verdict": body.get("verdict"),
        "detail": body.get("detail"),
        "check": body.get("check") if isinstance(body.get("check"), dict) else None,
        "scan_record_id": _run_id_of(scan_record_id),
        "run_id": run_id,
        "stop_id": stop_id,
        "state": state,
        "stopped_after_recording": stopped_after_recording,
        "body": body,
    }


def _retest_status(phase: str, *, run_id, state, reason=None, error=None,
                   http_status=None, body=None, started=True) -> dict:
    return {
        "answer": ANSWER_STATUS,
        "phase": phase,
        "run_id": run_id,
        # Only a run that may still be going has anything for a Stop to name.
        "stop_id": run_id if phase == RETEST_RUNNING else None,
        "state": state,
        "reason": reason,
        "error": error,
        "http_status": http_status,
        "started": started,
        "body": body,
    }


def _status_phase(state, *, http_status: int) -> str:
    """The phase an `answer: "status"` body is in. A 202 is always running.

    Only an end state the registry names is an end: ``aborted`` stopped, ``failed``
    failed, ``completed`` ended without a verdict. Any other state -- going, none at
    all, or one this backend does not know (``starting``, ``Running``) -- is a run
    not known to have ended: running, and stoppable by its id. It was read as
    ``ended_without_verdict`` with no stop id: a run that may still be scanning the
    customer, with its only stop handle dropped (round 5, E3)."""
    if http_status == 202:
        return RETEST_RUNNING
    if state == RUN_ABORTED:
        return RETEST_STOPPED
    if state == RUN_FAILED:
        return RETEST_FAILED
    if state == RUN_COMPLETED:
        return RETEST_ENDED
    return RETEST_RUNNING


def read_retest_answer(client: CyberEngineClient, resp: requests.Response) -> dict:
    """The engine's answer to ``POST /api/remediation/retest``, read by its ``answer``."""
    path = "/api/remediation/retest"
    status = resp.status_code

    header_run = _header_run_id(resp)
    if not (200 <= status < 300) and header_run is not None and _body_run_id(resp) is None:
        # A refusal whose body names no run -- a proxy replaced it with its own page,
        # or #71's status lost its `run_id` -- still carrying #71's X-Run-Id: a run
        # was registered, and whether its work started is unknown -- running,
        # stoppable by that id, until it is read.
        return _retest_status(RETEST_RUNNING, run_id=header_run, state=None,
                              error="the engine's answer names no run; its X-Run-Id does",
                              http_status=status, body=None)

    if status in (429, 500):
        named = client._status_answer(resp)
        run_id = _run_id_of(named.get("run_id")) if named else None
        if run_id is not None:
            state = named.get("state")
            if status == 429:
                # The pool was full: the run was recorded FAILED and never started.
                return _retest_status(RETEST_REFUSED, run_id=None, state=state,
                                      error=named.get("error"), http_status=status,
                                      body=named, started=False)
            if state == RUN_FAILED:
                # Failed after it was registered, before its work started.
                return _retest_status(RETEST_FAILED, run_id=None, state=state,
                                      error=named.get("error"), http_status=status,
                                      body=named, started=False)
            # Failed after its work started: it is running, stoppable by this id.
            return _retest_status(RETEST_RUNNING, run_id=run_id, state=state,
                                  error=named.get("error"), http_status=status, body=named)

    if not (200 <= status < 300):
        # 503 (not admitted), 4xx, a bare 5xx: nothing this answer says started.
        raise client._refused(resp)

    try:
        body = client._read_json(resp, path)
    except EngineError:
        if header_run is None:
            raise
        # The engine took the retest and named its run in X-Run-Id; the body saying
        # what it is cannot be read. It may still be running, and is stopped by that id.
        return _retest_status(RETEST_RUNNING, run_id=header_run, state=None,
                              error="the engine's answer could not be read", http_status=status,
                              body=None)
    named_run = _run_id_of(body.get("run_id"))
    if header_run is not None:
        if ANSWER_FIELD not in body:
            # No `answer` to say what this body is (engine main never sends
            # X-Run-Id): a proxy's own JSON, or #71's answer with its `answer` lost.
            # The header names the run: not known to have ended -- running,
            # stoppable by that id.
            return _retest_status(RETEST_RUNNING, run_id=header_run, state=body.get("state"),
                                  error="the engine's answer names no run; its X-Run-Id does",
                                  http_status=status, body=body)
        if named_run is None:
            # A 202, a status or a verdict whose `run_id` was lost: the run is the
            # one the header names, read by what the body says of it.
            named_run = header_run

    if ANSWER_FIELD not in body:
        # Engine main: its verdict, synchronously, with the scan record id under
        # `run_id` and nothing a stop could name -- the retest is over. Neither
        # contract answers a 202, or a `scan_record_id`, without `answer`; read as
        # main's verdict either would be a check filed against an id that may be a
        # registry run, so neither is read.
        if status == 202 or "scan_record_id" in body or "verdict" not in body:
            raise EngineError(
                f"The engine answered a retest in a shape this backend does not read: "
                f"HTTP {status} with no `answer`. Nothing was read from it.",
                kind=ENGINE_UNREADABLE, status=status, run_id=None,
            )
        return _retest_verdict(body, scan_record_id=body.get("run_id"), run_id=None,
                               stop_id=None, state=None, stopped_after_recording=None)

    answer = body[ANSWER_FIELD]
    if status == 202 and answer != ANSWER_STATUS:
        raise EngineError(
            f"The engine answered a retest in a shape this backend does not read: HTTP 202 "
            f"with answer {answer!r}. A 202 is never a verdict; nothing was read from it.",
            kind=ENGINE_UNREADABLE, status=status, run_id=named_run,
        )
    if answer == ANSWER_VERDICT:
        state = body.get("state")
        stopped = body.get("stopped_after_recording")
        if state not in (None, *_RUN_ENDS):
            # A verdict whose run still reads as going -- or reads a state this
            # backend does not know (`starting`, `Running`) -- has not been known to
            # stop: it is read on (stoppable by its run id), never marked stopped
            # after recording, which said a stop had landed that nobody made and
            # dropped the stop handle (round 5, E3).
            return _retest_verdict(body, scan_record_id=body.get("scan_record_id"),
                                   run_id=named_run, stop_id=named_run, state=state,
                                   stopped_after_recording=None)
        if state in (RUN_ABORTED, RUN_FAILED) and not stopped:
            # A verdict on a run that ended without completing is one filed before a
            # stop landed: #71 names the stop. Said, even if it did not.
            stopped = state
        return _retest_verdict(body, scan_record_id=body.get("scan_record_id"),
                               run_id=named_run, stop_id=None, state=state,
                               stopped_after_recording=stopped or None)
    if answer == ANSWER_STATUS:
        phase = _status_phase(body.get("state"), http_status=status)
        if phase == RETEST_RUNNING and named_run is None:
            # Running, by its own account, and naming no run: nothing can collect it,
            # and nothing here can stop it. Refused as a scan start naming no run is,
            # and the missing stop handle is said.
            raise EngineError(
                f"The engine answered a retest HTTP {status} as running without naming its run, "
                "so there is nothing to collect -- and no stop handle: nothing here can stop it. "
                "Nothing was read from it.",
                kind=ENGINE_UNREADABLE, status=status, run_id=None,
            )
        return _retest_status(phase,
                              run_id=named_run, state=body.get("state"),
                              reason=body.get("reason"), error=body.get("error"),
                              http_status=status, body=body)
    raise EngineError(
        f"The engine answered a retest in a shape this backend does not read: answer "
        f"{answer!r} is neither a verdict nor a status. Nothing was read from it.",
        kind=ENGINE_UNREADABLE, status=status, run_id=named_run,
    )


def read_retest_run(status: dict, run_id: str) -> dict:
    """A retest run's ``/api/scans/{run_id}`` record, read.

    A verdict only by the rule the engine answers a waiting caller by: the run
    COMPLETED and its stored result carries one, or it was ABORTED after its
    check was filed (the result carries the verdict AND that check). A stopped
    run's stored ``{stopped, scan_incomplete}`` has no verdict and no check: it
    is a stop, and nothing was filed. A failed run keeps the runner's
    inconclusive verdict as its result, which is not a verdict on the finding.
    """
    state = status.get("state")
    result = status.get("result") if isinstance(status.get("result"), dict) else None
    done = status.get("done") is True
    has_verdict = result is not None and isinstance(result.get("verdict"), str)
    filed = has_verdict and isinstance(result.get("check"), dict)

    if done and state == RUN_COMPLETED and has_verdict:
        return _retest_verdict(result, scan_record_id=result.get("scan_record_id"),
                               run_id=run_id, stop_id=None, state=state,
                               stopped_after_recording=None)
    if done and state == RUN_ABORTED and filed:
        return _retest_verdict(result, scan_record_id=result.get("scan_record_id"),
                               run_id=run_id, stop_id=None, state=state,
                               stopped_after_recording=status.get("reason") or state)
    if not done or state not in _RUN_ENDS:
        # Not done -- or "done" with no end state, or one this backend does not know:
        # not known to have ended. Running, stoppable by its id; it was read as
        # ended_without_verdict with no stop id (round 5, E3).
        return _retest_status(RETEST_RUNNING, run_id=run_id, state=state,
                              reason=status.get("reason"), body=status)
    error = None
    if state == RUN_FAILED:
        error = (result or {}).get("error") or (result or {}).get("detail") or status.get("reason")
    phase = {RUN_ABORTED: RETEST_STOPPED, RUN_FAILED: RETEST_FAILED}.get(state, RETEST_ENDED)
    return _retest_status(phase, run_id=run_id, state=state, reason=status.get("reason"),
                          error=error, body=status)
