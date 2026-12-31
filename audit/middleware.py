import codecs
import ipaddress
import json
import logging
import re
import threading
import time
import uuid
from array import array
from bisect import bisect_left, bisect_right
from urllib.parse import quote_plus, unquote_plus, urlencode, urlsplit

import requests
from django.conf import settings
from django.core.exceptions import RequestDataTooBig, SuspiciousOperation
from django.http import JsonResponse, UnreadablePostError
from urllib3.exceptions import HTTPError as Urllib3Error

# Each route's own body bound, imported by name, here, when the gateway is loaded:
# the very constant the route's 413 compares the declared length against, never a
# copy and never a number (DECLARED_BODY_BOUNDS, below). Nothing of it is imported or
# looked up by a name built at runtime while a request is served: an import inside a
# request can wait on the interpreter's import lock, and this gateway sits beside the
# stop judgement.
from assurance.achilles_results import MAX_BODY_BYTES as _SCAN_RESULT_BOUND
from assurance.effect_reconciliation import MAX_BODY_BYTES as _RECEIPT_BOUND
from assurance.identity_evidence import MAX_BODY_BYTES as _IDENTITY_RECORD_BOUND
from assurance.observed_effects import MAX_BODY_BYTES as _OBSERVED_EFFECT_BOUND
from assurance.observed_outcomes import MAX_BODY_BYTES as _OUTCOME_BATCH_BOUND
from assurance.oplog import log_later
from safety import collection, gateway, outbound
from safety.ready import load_what_a_request_needs
from safety.stops import answer_in_json, is_stop, is_way_to_a_stop, stands_before, view_name as stops_view_name

from . import gateway_approval, gateway_record, gateway_routes, unanswered

logger = logging.getLogger(__name__)


def _let_go(hold):
    """Let a stop's collector hold go, never raising into the stop: what goes
    wrong is logged from the log thread (a stop's own thread never waits on a
    log sink), and a hold that stays held is withdrawn at HOLD_LIMIT."""
    try:
        hold()
    except Exception:  # noqa: BLE001 - a stop is answered whatever letting its hold go does
        log_later(logging.ERROR, "a stop's garbage-collector hold could not be let go; it is withdrawn "
                  "at safety.collection.HOLD_LIMIT", exc=True, logger_name=__name__)


class RequestMetadataMiddleware:
    """
    Attaches request metadata for audit logging.
    Does NOT write audit logs itself.
    """

    def __init__(self, get_response):
        self.get_response = get_response
        # The handler is being built: every app is ready and no request was taken yet.
        load_what_a_request_needs()

    def __call__(self, request):
        request.audit_metadata = {
            "request_id": str(uuid.uuid4()),
            "ip_address": client_ip(request),
            "user_agent": request.META.get("HTTP_USER_AGENT", ""),
            "method": request.method,
            "path": request.path,
        }
        return self.get_response(request)


def client_ip(request):
    """
    The caller's address, trusting X-Forwarded-For only behind a known proxy.

    The first value in that header used to be taken unconditionally. Any client
    can set it, and this address is the only key the engine's rate limiter and
    block table use, so a caller could rotate the header to evade rate limiting
    entirely, or forge one request to get somebody else's address blocked.

    Set DEFENDER_TRUSTED_PROXY_COUNT to the number of proxies that append to
    the header in front of this service. Zero, the default, means the header is
    not trusted at all.
    """
    remote = request.META.get("REMOTE_ADDR")
    try:
        depth = int(getattr(settings, "DEFENDER_TRUSTED_PROXY_COUNT", 0) or 0)
    except (TypeError, ValueError):
        # A misconfigured setting used to raise here, on every request.
        logger.error("DEFENDER_TRUSTED_PROXY_COUNT is not a number; not trusting the header")
        depth = 0
    if depth <= 0:
        return remote

    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    hops = [hop.strip() for hop in forwarded.split(",") if hop.strip()]
    if not hops:
        return remote

    # Count from the right: the rightmost entries were added by our own
    # proxies and are the only ones a client cannot control.
    index = len(hops) - depth
    candidate = hops[index] if 0 <= index < len(hops) else remote

    # Even a trusted position can hold anything the hop in front of it copied
    # in. A value that is not an address was passed on to the engine's block
    # table verbatim, so `1.2.3.4:8080` and `1.2.3.4` were different callers.
    try:
        ipaddress.ip_address(candidate)
    except (ValueError, TypeError):
        return remote
    return candidate


# Request bodies are forwarded to the engine for inspection. These never are:
# the engine learns nothing from a credential that it could not learn from the
# path, and forwarding them puts passwords and refresh tokens into another
# service's logs.
SENSITIVE_PATHS = ("/api/token", "/admin/login", "/api/accounts/users", "/api/accounts/provider-sign-in", "/api/accounts/saml")

# Only these content types are worth inspecting. A multipart upload is skipped:
# forwarding it would copy the whole file into another service.
INSPECTABLE_TYPES = ("application/json", "application/x-www-form-urlencoded", "text/plain")

# Paths that never carry an attack worth a synchronous round trip.
#
# "/api/detection/defender/" is here for a different reason: it is the log
# analysis endpoint, so its body is attack text the analyst deliberately
# submitted for inspection. Scoring it as the caller's own behaviour meant
# pasting one hostile log line got the analyst's address blocked from the whole
# platform. Content a user submits for analysis is not conduct.
SKIP_PREFIXES = (
    "/static/",
    "/media/",
    "/admin/jsi18n/",
    "/api/health/",
    "/api/detection/defender/",
)

# Key fragments whose values are replaced before the body is forwarded.
_SENSITIVE_KEY_PARTS = (
    "pass", "pwd", "secret", "token", "authorization", "auth", "api_key", "apikey",
    "api-key", "credential", "session", "cookie", "private_key", "privatekey",
    "otp", "mfa", "totp", "ssn", "signature", "client_secret",
)

REDACTED = "[redacted]"

# Every spelling of "no". Reading only "block" meant "deny" was permission,
# which is the failure the explicit `allow` boolean was added to prevent and
# which the comment in __call__ already claimed to have fixed.
_BLOCKING_ACTIONS = frozenset({"block", "blocked", "deny", "denied", "refuse", "refused", "reject", "rejected"})


def _is_sensitive_key(key):
    """Whether ``key`` names a secret -- the ONE judgement every path uses.

    casefold, not lower: "paſſword".lower() keeps the ſ, and "paßword" only
    becomes "password" when folded. And both spellings of each part: the plain
    substring ("private_key") and the text path's separator-tolerant pattern
    ("private-key"). Three predicates had drifted apart, so a key one path
    redacted another forwarded."""
    text = str(key)
    lowered = text.casefold()
    # The pattern runs on the raw key: it is compiled re.I, which already matches
    # ſ, K and İ, and none of its separator-tolerant spellings (private-key,
    # api-key, client-secret) holds a letter that casefolding expands.
    return (
        any(part in lowered for part in _SENSITIVE_KEY_PARTS)
        or _SENSITIVE_TEXT_PART.search(text) is not None
    )


def _redact_structure(value):
    """Replace every value under a sensitive key, at any depth and of any type."""
    if isinstance(value, dict):
        return {
            key: (REDACTED if _is_sensitive_key(key) else _redact_structure(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_structure(item) for item in value]
    return value


# Fallback for text that is neither valid JSON nor a form body: a JSON-ish
# "key": value pair, or a bare key=value / key: value pair. The value runs to
# the end of the line for a colon (so `Authorization: Bearer x` loses the whole
# credential, not just the word "Bearer") and to the next separator otherwise.
#
# FAIL CLOSED. Text on this path is by definition not well formed, and seven
# rounds of point fixes each found another shape whose value the scanner ended
# too early: a quote the cut left open, `[Summer]2024-S3CR3T`, SQL's `'o''x'`,
# a key that lost its opening quote. So a value keeps a precise end only when a
# delimiter plainly follows it -- a comma, `&`, `;`, a line break, the end of the
# text, or whitespace and then the next key -- and that delimiter is not inside a
# string, a group or another key's value that the value swallowed. Anything else
# means the scanner cannot tell where the secret stops, and the value is redacted
# to the end of its line, and on past any string or group opened on it; that is
# reported, so a sensitive key planted in front of an attack cannot quietly blind
# the engine to it.
#
# A SCAN, not one regex. The single pattern this replaces put a sensitive-part
# alternation between two unbounded runs of key characters -- a class that
# includes `[` and `]` -- and could start at every position inside a run. A body
# of brackets that is not JSON (so the structured path fails) took quadratic time
# with a large constant: eight kilobytes held a worker for seven seconds, before
# authentication, on any route. Here a key token may only START where a run of
# key characters starts, so each run is tried once; whether it names a secret is
# decided in Python, and the value is matched once, anchored where the key ends.
# `\w`, not `A-Za-z0-9_`: a key in any script is one token. With ASCII only,
# "Passwörter=hunter2" split at the ö into "Passw" and "rter", neither of which
# the separator follows, and the value went through.
_KEY_CHARS = r"\w.\[\]-"
# A key may be bare, double-quoted, or single-quoted: `{'password': 'x'}` is not
# JSON, so it reaches this path. The closing quote need not match the opening
# one, or have one at all: `{password": "x"}` -- a key that lost its opening
# quote -- was read by nothing, and its value went through.
#
# Case-insensitive, as the pattern it replaces was: under re.I, [A-Za-z] also
# matches the letters whose case folds into ASCII (ſ U+017F -> s, K U+212A -> k),
# so "paſſword=hunter2" was one key token and redacted. Without it the ſ split
# the token and the secret went through.
_TEXT_KEY = re.compile(
    r'(["\']?)(?<![' + _KEY_CHARS + r'])([' + _KEY_CHARS + r']+)(["\']?)\s*([:=])\s*', re.I
)
_SENSITIVE_TEXT_PART = re.compile(
    "|".join(part.replace("_", "[_-]?") for part in _SENSITIVE_KEY_PARTS), re.I
)
# Where a quoted string ends: at the first quote of its kind after it that is not
# escaped, that is, one with an even run of backslashes (or none) in front of it.
# That is exactly where `"[^"\\]*+(?:\\.[^"\\]*+)*+"` stops, from ANY opening
# quote: the run in front of a later quote cannot reach back past the quote that
# opened the string, so which quotes close strings does not depend on where a
# string opened. They are found once per text (see _Scan) and a string's end is
# looked up, never read. A backslash-newline is an escape like any other and does
# not end the string early -- a value cut there left the rest of the secret in
# clear. And nothing is kept per character: the alternation this once replaced
# took 1.3 GB for one 10 MB string, before authentication.
_QUOTES = "\"'"
_OPENERS = "[{"
_CLOSERS = "]}"
# What may follow a value whose end is certain: any closing brackets, then a
# delimiter or the end of the text -- or whitespace and the next key, as in
# `password="x" q="UNION SELECT"`.
_AFTER_CLOSERS = r"(?:[ \t]*+[\]})])*+"
_CLEAN_END = re.compile(
    _AFTER_CLOSERS + r"[ \t]*+(?:[,&;\r\n]|\Z)"
    + "|" + _AFTER_CLOSERS + r"[ \t]++[\"']?[" + _KEY_CHARS + r"]++[\"']?[ \t]*+[:=]"
)
# The clean ends that are a line break: the line break a value ends at, past any
# closing brackets and blanks after it. The break may split a key from its value
# (see _key_across).
_CLEAN_BREAK = re.compile(_AFTER_CLOSERS + r"[ \t]*+[\r\n]")
# An unquoted value that stopped at a delimiter mid-line is only certain if the
# delimiter cannot be inside something the value opened: `password: a[b,SECRET]`
# stopped at the comma, and `password: x"y,SECRET"` inside a string. A quote as
# the last thing in the value, after a character of it, is the close of a string
# around the whole pair, as in `"token: abc", "q": 1`. (A quote where a value or
# an element starts is no close: see _unquoted_end, which has followed it by now.)
_DOUBT = re.compile(r"[\[{(]|[\"'](?![ \t]*\Z)")
# Everything in a bracketed value that is neither a quote nor a bracket.
_GROUP_TEXT = re.compile(r"[^\"'\[\]{}]++")
# Where an unquoted value stops, after each separator.
_STOPS = {":": "\r\n,}]", "=": "&;\r\n"}


class _Scan:
    """``text``, and where in it the characters the text pass looks for are.

    Every question of the form "where is the next X from here" -- the next line
    break, the next delimiter of an unquoted value, the next quote or bracket, the
    quote that closes a string -- is answered by bisecting positions found once
    per text, never by reading forward from where it is asked. Reading forward was
    the trap: a value was read to the end of its line from each key on that line,
    so a line of keys took quadratic time -- 27 seconds for 256 KiB, before
    authentication, on every content type inspected. A question now costs
    O(log n) wherever it is asked, and in whatever order.
    """

    _FIND = {
        "line": re.compile(r"[\r\n]"),
        # _STOPS.
        ":": re.compile(r"[\r\n,}\]]"),
        "=": re.compile(r"[&;\r\n]"),
        # What can open a string or a group inside an unquoted value.
        "open": re.compile(r"[\[{\"']"),
        # A quote that closes strings. The run of backslashes is taken whole,
        # possessively, so an odd one cannot give one back to the quote.
        '"': re.compile(r'(?<!\\)(?:\\\\)*+"'),
        "'": re.compile(r"(?<!\\)(?:\\\\)*+'"),
    }

    def __init__(self, text):
        self.text = text
        self.length = len(text)
        self._found = {}

    def _positions(self, name):
        found = self._found.get(name)
        if found is None:
            # The last character of each match: the one character, or the quote
            # after a run of backslashes. Eight bytes a position.
            found = array("q", (match.end() - 1 for match in self._FIND[name].finditer(self.text)))
            self._found[name] = found
        return found

    def next(self, name, index):
        """Where the first ``name`` at or after ``index`` is, or the length of the text."""
        found = self._positions(name)
        at = bisect_left(found, index)
        return found[at] if at < len(found) else self.length

    def line_end(self, index):
        return self.next("line", index)

    def line_start(self, index):
        found = self._positions("line")
        at = bisect_left(found, index)
        return found[at - 1] + 1 if at else 0

    def string_end(self, quote):
        """Just past the quote that closes the string opening at ``quote``, or
        ``None`` if none does."""
        found = self._positions(self.text[quote])
        at = bisect_right(found, quote)
        return found[at] + 1 if at < len(found) else None


def _bracketed_end(scan, start):
    """Where the array or object opening at ``start`` closes, or ``None`` if it
    never does.

    A value under a sensitive key can be a list of secrets. The value patterns
    stop at the first `,` or `]`, so `"tokens": ["t1", "SECRET"]` lost only
    `["t1"` and forwarded the rest. One pass, strings of either quote skipped
    whole, so a bracket inside a string does not count: `['a]b', 'SECRET']` is a
    Python list, and skipping only double-quoted strings closed it at the `]`.
    """
    text = scan.text
    depth = 0
    index = start
    length = scan.length
    while index < length:
        char = text[index]
        if char in _QUOTES:
            index = scan.string_end(index)
            if index is None:
                return None
            continue
        if char in _OPENERS:
            depth += 1
        elif char in _CLOSERS:
            depth -= 1
            if depth == 0:
                return index + 1
        else:
            index = _GROUP_TEXT.match(text, index).end()
            continue
        index += 1
    return None


def _starts_element(text, index):
    """Whether the character at ``index`` stands where a value or an element starts:
    after `:`, `=`, an opening bracket or a delimiter, and any blanks."""
    index -= 1
    while index >= 0 and text[index] in " \t":
        index -= 1
    return index < 0 or text[index] in ":=[{(,;&\r\n"


# What a key's separator is followed by before its value: blanks and line breaks
# alike, as the trailing `\s*` of _TEXT_KEY and _KEY_CLOSE reads them.
_BLANKS = re.compile(r"\s*+")


def _value_after(text, index, separator):
    """Where the value of a key whose ``separator`` ends at ``index`` begins, read
    past blanks and line breaks as the scan reads a key; ``None`` if nothing there
    can hold more than blanks.

    Mirrors _text_value, which also tries each position back to the separator:
    after a stop, the only earlier start that holds more than blanks is a blank
    on the stop's own line before a closing bracket that does not end cleanly --
    `password:\\n ]SECRET` is redacted to the end of that line."""
    value = _BLANKS.match(text, index).end()
    if value == len(text):
        return None
    char = text[value]
    if char not in _STOPS[separator]:
        return value
    if (
        char in _CLOSERS
        and value > index
        and text[value - 1] not in "\r\n"
        and _CLEAN_END.match(text, value) is None
    ):
        return value
    return None


# One character of a token key, as _TEXT_KEY reads them.
_KEY_CHAR = re.compile("[" + _KEY_CHARS + "]", re.I)


def _key_across(scan, start, end):
    """A sensitive key that the line break at ``end`` splits from its value, ending
    in the text from ``start``: ``(separator, index past it)``, else ``None``.

    The scan reads the key after a value only from where the value ends, so a key
    split from its own value by the line break the value stops at was read by
    nothing, and its value -- the next line -- went through, reported as nothing:
    `Token: 9f8e7d6c Password:\\nhunter2`. Read here as the scan reads a key
    anywhere else, since nothing else will:

    - its separator in this value, or its last character, with the separator
      after the break -- the blanks around a separator are the only part of a key
      a line break can fall in;
    - a token key as _TEXT_KEY reads one: the whole run of key characters, back
      to where it began, which may be before ``start``. A value read on from a
      `]` it stopped at, or from the quote that closed it, begins inside the run:
      `session_id: a#[x]secret:\\n...`, `token:"session_id":\\n...`;
    - a quoted key as _QuotedKeys reads one: `Cookie: abc "session id":\\n...`
      -- only the quoted reading sees a secret in "session id", whose last word
      names nothing. Its opening quote is looked for on its closing quote's line,
      or back to ``start`` when that is on an earlier line: a quote before both
      is one the scan has read past, and only _QuotedKeys reads a quoted key
      back past where the scan has read to. A quote in the text from ``start``
      is not: a string value can span lines and close a key itself,
      `token: "a\\nsession id"\\n: ...`, as the scan reads it anywhere else.

    Linear: it looks back over the blanks before one separator, one run of key
    characters and one stretch back to a quote -- within its line or the text
    from ``start``, which the value it is in has read -- and forward over the
    blanks after one line break. A separator or a line break ends a constant
    number of values -- the value it is in and the readings of that same line --
    so each of those is looked at a constant number of times."""
    text = scan.text
    before = end
    while before > start and text[before - 1].isspace():
        before -= 1
    if before > start and text[before - 1] in ":=":
        separator, past = text[before - 1], before
        last = before - 1
        while last > 0 and text[last - 1].isspace():
            last -= 1
        last -= 1
    elif before > start:
        after = _BLANKS.match(text, end).end()
        if after == scan.length or text[after] not in ":=":
            return None
        separator, past = text[after], after + 1
        last = before - 1
    else:
        return None
    if last < 0:
        return None
    # The token reading: the run, and a closing quote after it if there is one.
    run_end = last if text[last] in _QUOTES else last + 1
    run_start = run_end
    while run_start > 0 and _KEY_CHAR.match(text, run_start - 1):
        run_start -= 1
    if run_start < run_end and _is_sensitive_key(text[run_start:run_end]):
        return separator, past
    # The quoted reading.
    if text[last] not in _QUOTES:
        return None
    floor = min(scan.line_start(last), start)
    if _escaped(text, last, floor):
        return None
    opening = _opening_quote(text, last, floor)
    if opening < 0 or not _is_sensitive_key(_decoded_name(text[opening:last + 1])):
        return None
    return separator, past


def _unquoted_end(scan, start, stops, split=None):
    """Where an unquoted value from ``start`` ends, as ``(end, held)``: at the first
    of ``stops`` -- the delimiters after a separator, or "line" for a line break
    -- that no reading of what the value holds puts inside something.

    `api_key=abc123, password: ";SECRETTAIL"` stopped at the `;` INSIDE the next
    field's string: the quote before it was taken for the close of a string
    around the pair, the value was called certain, and `;SECRETTAIL"` went
    through, unreported. `api_key=abc, password: x;SECRET` lost the same tail
    with no quote at all: an `=` value stops at `;`, but the value of the
    `password:` it swallowed runs, after a colon, to the end of the line. So:

    - A quote or bracket where a value or an element starts -- after `:`, `=`,
      an opening bracket or a delimiter -- opens a string or a group, and a stop
      inside it is not the end. One that never closes runs to the end of the
      text, as a quoted value does. A quote after a character of the value opens
      nothing: it closes a string around the pair, or is an apostrophe. Nor does
      a bracket there: `password: a[b` is a value to the end of its line.
    - EVERY such quote counts, the ones inside a string included, because which
      quote opens and which closes cannot be told from inside a string -- and a
      read can begin inside one: a quoted key read back from a quote in the
      middle of `'a: b,', "c": 'SECRET\n...'` has a value that begins in
      `'a: b,'`. Pairing quotes from there took the `'` after `b,` for an opener,
      paired it with the one that opens 'SECRET, and cut that string at its line
      break. What is inside a group is read too: a bracket in a string, taken for
      one, closed at a `}` in the next field's string and hid the quote that
      opened it.
    - A sensitive key inside the value is still a key: if its own value would
      run past this one's end, this one swallowed it.
    - So is one that the line break ending the value splits from its own value
      (_key_across): `Token: 9f8e7d6c Password:\\nhunter2` stopped at the line
      break, where Password's blanks were cut short, and hunter2 -- which the
      scan reads as Password's value anywhere else -- went through, reported as
      nothing. Such a value is held, and runs on through the line its key's
      value starts on, read as the rest of the value is; a quote or bracket
      where that value starts opens something whatever stands before it.

    ``split`` is where such a key may begin to end, when that is before ``start``:
    a read that begins after a quoted or bracketed value, whose own closing quote
    or bracket may close a key the line break splits from its value
    (_value_end). It defaults to ``start``.

    ``held`` says the value swallowed another pair, so where it stops is not
    certain.

    Linear: each quote or bracket is looked at once and a string's end is a
    lookup; a group is followed only from outside every group already followed,
    so no text is read by two; keys are searched for from where the last search
    stopped; a key split from its value is read back once for each place the
    value ends (see _key_across); and all of it is inside the value returned,
    which is then redacted.
    """
    text = scan.text
    end = scan.next(stops, start)
    held = False
    index = start
    at = -1
    grouped = start
    # Where a swallowed key's value starts on a later line: a quote or bracket
    # there opens a string or group whatever stands before it, as it does
    # where the scan reads that value on its own.
    opens = -1
    # Where the text a key split from its value can end in begins: the value,
    # then each such key's value -- so every one found is past the last, and
    # the read moves on whatever counts as a blank.
    split = start if split is None else split
    while True:
        # The next quote or bracket that opens something, carried over while the
        # scan has not reached it.
        if at < index:
            at = scan.next("open", index)
        while at < end and at != opens and (
            not _starts_element(text, at) or (text[at] not in _QUOTES and at < grouped)
        ):
            at = scan.next("open", at + 1)
        key = _TEXT_KEY.search(text, index, min(at, end))
        while key is not None and not _is_sensitive_key(key.group(2)):
            key = _TEXT_KEY.search(text, key.end(), min(at, end))
        brk = _CLEAN_BREAK.match(text, end) if key is None and at >= end else None
        if brk is not None:
            # No key is left to read before the line break -- the value's end, or
            # past the closing brackets and blanks after the string or group that
            # ends it, `"a\nsession_id" \n: SECRET` -- but the break may split one
            # from its value.
            across = _key_across(scan, split, brk.end() - 1)
            if across is not None:
                # That value is where the scan would read it: past the break,
                # on the first line with more than blanks.
                value = _value_after(text, across[1], across[0])
                if value is None:
                    return end, held
                held = True
                opens = index = split = value
                end = scan.line_end(value)
                continue
        if key is not None:
            # It runs past this value's end if its own would. Then the value is
            # held, and redacted to the end of its line: the key's own value can
            # run no further than that, the end of its line being a stop too.
            index = key.end()
            if index < scan.length and text[index] not in _STOPS[key.group(4)]:
                held = held or scan.next(key.group(4), index) > end
            continue
        if at >= end:
            return end, held
        if text[at] in _QUOTES:
            close = scan.string_end(at)
        else:
            close = grouped = _bracketed_end(scan, at)
        if close is None:
            return scan.length, True
        index = at + 1
        if close > end:
            held = True
            if stops == "line" and _CLEAN_END.match(text, close):
                # Read to the end of a line, a string or group that ran onto a
                # later one and ends cleanly there ends it, as it would end a
                # bracketed value -- unless something inside it runs further.
                end = close
            else:
                end = scan.next(stops, close)


def _rest_of_line(scan, index, split=None):
    """Where a value with no certain end is redacted to: the end of the line
    ``index`` is on -- read as _unquoted_end reads a value, so a string or group
    that opens on that line and closes on a later one takes that line too.
    ``split`` is where the value began, if before ``index`` (see _unquoted_end).

    The plain end of the line fell inside the next field's string whenever the
    field after a doubtful value held a line break in quotes:
    `pwd= a, 'name' = "b"; "password":'\r\nSECRET'` lost everything up to the
    `\r` and forwarded `SECRET`."""
    return _unquoted_end(scan, index, "line", split)[0]


def _value_end(scan, start, separator):
    """Where the value starting at ``start`` ends, and whether that end is certain;
    ``None`` if there is no value there.

    An end that is not certain is the end of the line (see _rest_of_line): the
    value is redacted through it. A quote or bracket that never closes may span
    lines, so a value that opens one runs to the end of the text.
    """
    text = scan.text
    length = scan.length
    if start >= length:
        return None
    char = text[start]
    if char in _OPENERS:
        end = _bracketed_end(scan, start)
    elif char in _QUOTES:
        end = scan.string_end(start)
    else:
        # A value that is neither quoted nor bracketed runs to the end of its
        # line after a colon, or to the next pair after an equals sign.
        if char in _STOPS[separator]:
            return None
        end, held = _unquoted_end(scan, start, separator)
        if held:
            return _rest_of_line(scan, end), False
        if end == length or text[end] in "\r\n":
            # The whole rest of the line: nothing is left on it to lose.
            return end, True
        if _DOUBT.search(text, start, end):
            return _rest_of_line(scan, end), False
        if text[end] not in _CLOSERS:
            return end, True
        # Stopped at a closing bracket, which ends the value only if a delimiter
        # follows it: `password: abc]SECRET` is one value.
    if end is None:
        return length, False
    # What follows the value is read from where it ends, but a key the line
    # break after it splits from its value can end in the value itself: its own
    # closing quote or bracket can close one (see _key_across).
    if _CLEAN_END.match(text, end) is None:
        return _rest_of_line(scan, end, start), False
    if _CLEAN_BREAK.match(text, end):
        # So a clean end at a line break is certain only if the break splits no
        # key from its value: `token:"session_id"\n:SECRET` forwarded SECRET and
        # called the body cleanly inspected, where the scan reads "session_id" as
        # a key anywhere else. The rest of the line is read as a doubtful value's
        # is; a key the break splits from its value holds this one, which then
        # runs on through the line that key's value is on, and is reported.
        across, held = _unquoted_end(scan, end, "line", start)
        if held:
            return across, False
    return end, True


# A line break, any blank lines, and the indentation of the next line with text.
_NEXT_LINE = re.compile(r"(?:\r\n?|\n)(?:[ \t]*+(?:\r\n?|\n))*+([ \t]*+)")
_INDENT = re.compile(r"[ \t]*+")


def _continued(scan, separator_at, end):
    """``end`` carried over every following line indented deeper than the line the
    key's separator is on.

    A value that runs to the end of its line does not always end there: under
    `private_key: |` the key itself is on the indented lines after it, and a
    folded header or a YAML scalar continues the same way. Those lines went
    through in clear. Whether the text is YAML cannot be known here, so a value
    carried over is reported as one without a certain end. A line carried over is
    read to its end as a doubtful value is (_rest_of_line): its end fell inside a
    quoted value with a line break in it, and the rest of that went through."""
    text = scan.text
    line = scan.line_start(separator_at)
    depth = _INDENT.match(text, line).end() - line
    while True:
        following = _NEXT_LINE.match(text, end)
        if following is None or len(following.group(1)) <= depth:
            return end
        end = _rest_of_line(scan, following.end())


def _text_value(scan, start, separator_at, separator):
    """Where the value after a separator ends, as ``(end, certain)``, or ``None``.

    Tried where the whitespace after the separator ends, then -- as the pattern
    this replaces did by backtracking -- at each earlier position back to the
    separator. Every failed attempt there is at a line break, which is a
    delimiter and fails at once.
    """
    for index in range(start, separator_at, -1):
        found = _value_end(scan, index, separator)
        if found is not None:
            end, certain = found
            if end < scan.length and scan.text[end] in "\r\n":
                carried = _continued(scan, separator_at, end)
                if carried != end:
                    return carried, False
            return found
    return None


# QUOTED keys the token scan cannot read: one with a space (`"client secret"`),
# JSON escapes (`"p\u0061ssword"`), or single quotes (`'new password'`), in a body
# that is not JSON (a trailing comma) and so reaches this path, where the
# structured path would have redacted it.
#
# ANCHORED ON THE SEPARATOR, walking back. Every quote followed by `:` or `=`
# closes a candidate key; its opening quote is the nearest unescaped quote of the
# same kind before it. Pairing quotes from the start of the text went wrong at
# the first stray quote -- `{"size": 5", ...}` -- and every quoted key after it
# was read as a value. Walking back from each separator needs no pairing at all,
# so a stray quote costs nothing after it. Each character is scanned once: the
# walk back never passes the previous candidate's closing quote.
#
# Nor past where the scan has read to -- but for the quote a redacted value ends
# on, which may open a key as well as close that value. A key that lost its
# opening quote opens on the quote that closed the value before it:
# `{"q": "a", session id": "S3CR3T"}` was redacted, and after `"otp"`, whose
# value the scan had redacted and read past, the same S3CR3T was forwarded as
# cleanly inspected. A key read from that quote reads the quote twice, which is
# reported. And its value is text the scan used to read on through, where the
# key after it could open -- `{"otp": "a", session id": ["b"], secret key":
# "S3CR3T"}` -- so the walk back goes on into the value of each key that opens
# before where the scan has read to (see _text_redaction). The quote a value
# ends on may have closing brackets, a comma or blanks after it in that value --
# `{"otp": ["a"], session id": "S3CR3T"}` forwarded S3CR3T as cleanly inspected
# as well, where `"q"` in place of `"otp"` had it redacted (see _last_quote).
_KEY_CLOSE = re.compile(r"([\"'])\s*+([:=])\s*+")


# What a value may hold after the quote it ends on (see _last_quote).
_AFTER_LAST_QUOTE = frozenset(" \t\r\n,)]}")


def _escaped(text, index, floor):
    """Whether the character at ``index`` follows an odd run of backslashes that
    starts no earlier than ``floor``."""
    run = 0
    while index - 1 - run >= floor and text[index - 1 - run] == "\\":
        run += 1
    return run % 2 == 1


def _opening_quote(text, close, bound):
    """The nearest unescaped quote like the one at ``close`` before it, no earlier
    than ``bound``; -1 if there is none."""
    quote = text[close]
    start = close
    while True:
        start = text.rfind(quote, bound, start)
        if start < 0 or not _escaped(text, start, bound):
            return start


_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.))", re.S)
_ESCAPED_CHARS = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _decoded_name(quoted):
    r"""A quoted key as the structured path would read it.

    JSON's escapes are read as JSON reads them: `"o\tp"` is o, tab, p, and names
    nothing. Any other backslash is dropped rather than judged raw:
    `"p\u0061ssword\x"` is not JSON at all, and judged raw it read
    "p\u0061ssword", which names nothing, and the value went through. Python's
    escapes in a single-quoted key are the same ones."""
    return _ESCAPE.sub(
        lambda m: chr(int(m.group(1), 16)) if m.group(1) else _ESCAPED_CHARS.get(m.group(2), m.group(2)),
        quoted[1:-1],
    )


class _QuotedKeys:
    """The quoted keys of ``text``, in order, each read back from its separator."""

    def __init__(self, text):
        self.text = text
        self.closes = _KEY_CLOSE.finditer(text)
        self.floor = 0
        self.pending = None

    def peek(self, pos, lower=None):
        """The next candidate that closes at or after ``pos`` and opens at or after
        ``lower`` (``pos`` by default), as ``(start, close)``."""
        text = self.text
        lower = pos if lower is None else lower
        while True:
            if self.pending is not None:
                if self.pending[0] >= lower:
                    return self.pending
                # The scan ran past this key's opening quote. Read back again
                # from where it stopped, no other quote would open it: the scan
                # stops only at a delimiter, a line break or just past a
                # separator, never inside a run of backslashes that could change
                # which quote is escaped.
                self.pending = None
                continue
            close = next(self.closes, None)
            if close is None:
                return None
            quote = close.start(1)
            if _escaped(text, quote, lower):
                continue
            if quote < pos:
                # In a value the scan read past: no key closes there, and none
                # after it opens before it, as when that value is kept.
                self.floor = quote + 1
                continue
            bound = max(lower, self.floor)
            self.floor = quote + 1
            start = _opening_quote(text, quote, bound)
            if start >= 0:
                self.pending = (start, close)

    def take(self):
        self.pending = None


def _token_pair(scan, key):
    """``(key_start, key_text, end, certain)`` for a sensitive token key with a
    value, else ``None``."""
    if not _is_sensitive_key(key.group(2)):
        return None
    value = _text_value(scan, key.end(), key.start(4), key.group(4))
    if value is None:
        return None
    return (key.start(), scan.text[key.start():key.end(3)], *value)


def _quoted_pair(scan, start, close, pos):
    """The same for a quoted key, which may open before ``pos`` (see _QuotedKeys).

    A key/value pair can be written INSIDE the quotes -- `'s my token: abc and
    the users': x` walks back from the second quote to the first -- and the
    quoted key is copied out verbatim. So such a pair's own value is redacted
    too, through whichever reading ends latest. A key that merely ENDS in a
    separator, `{"New Password:": "x"}`, is not one: nothing follows it but the
    closing quote. The pairs before ``pos`` are in a value already redacted."""
    text = scan.text
    quote = close.start(1)
    if not _is_sensitive_key(_decoded_name(text[start:quote + 1])):
        return None
    # This key's own value first: a quoted key with none is no pair, and the pairs
    # inside it are then read by the main scan as it passes them, once. Reading
    # them here as well and throwing them away was a second read of every one.
    value = _text_value(scan, close.end(), close.start(2), close.group(2))
    if value is None:
        return None
    end, certain = value
    # Which reading is right cannot always be told: `{a: "b", user_token: ":"}`
    # reads back from the quote of ":" to the quote that closed "b", and a
    # missing comma puts a real key in the same place. Picking one reading
    # forwarded the other's secret, so every reading's value is redacted, through
    # the latest end, and reported -- unless only one reading parses at all.
    #
    # The pairs inside are read as the main scan reads pairs: left to right, and
    # a key inside a value already read is part of that value, not a new pair.
    # Reading every key inside from scratch read the same text once per key: one
    # quoted key holding `token: a ` 29,000 times took 27 seconds, since each read
    # ran to the end of the line.
    first = None
    ends = []
    reach = start
    for inner in _TEXT_KEY.finditer(text, max(start + 1, pos), quote):
        if inner.start() < reach or not _is_sensitive_key(inner.group(2)):
            continue
        if inner.end() == quote:
            # A key that ends in its separator, like "New Password:". Read as a
            # pair, its value begins on the closing quote; that reading counts
            # only where the key opens where no key can, and a string on that
            # quote ends cleanly -- looked at no further than the string.
            found = None if _opens_a_key(text, start) else _held(scan, quote)
        else:
            found = _text_value(scan, inner.end(), inner.start(4), inner.group(4))
        if found is None:
            continue
        if first is None:
            first, first_certain = inner, found[1]
        ends.append(found[0])
        reach = found[0]
    if first is None:
        return start, text[start:quote + 1], end, certain
    latest = max(end, *ends)
    # Precise only where the first pair's own reading is, reaches furthest, and
    # this key's reading is no clean parse: then what went is that pair's value
    # and nothing more, as in a list after an unquoted key that holds a ":".
    precise = first_certain and ends[0] == latest and not certain
    return first.start(), text[first.start():first.end(3)], latest, precise


def _opens_a_key(text, index):
    """Whether the quote at ``index`` stands where a key can open: at the start of
    the text or a line, or after `{`, `[`, `(`, `,` or `;`."""
    index -= 1
    while index >= 0 and text[index] in " \t":
        index -= 1
    return index < 0 or text[index] in "{[(,;\r\n"


def _held(scan, quote):
    """``(end, True)`` for a string opening on ``quote`` that closes and ends
    cleanly -- a value the quote may belong to -- else ``None``."""
    end = scan.string_end(quote)
    if end is None or _CLEAN_END.match(scan.text, end) is None:
        return None
    return end, True


def _last_quote(scan, end):
    """Where the quote is that a value ending at ``end`` ends on -- past any closing
    brackets, commas and blanks after it, as in `["a"]` or `'a',` -- if no
    backslash escapes it: one that closes a string, and so may open a key. Else
    ``end``."""
    text = scan.text
    index = end
    while index > 0 and text[index - 1] in _AFTER_LAST_QUOTE:
        index -= 1
    if index > 0 and text[index - 1] in _QUOTES and scan.next(text[index - 1], index - 1) == index - 1:
        return index - 1
    return end


def _text_redaction(text):
    """``text`` with the value after every sensitive ``key:`` / ``key=`` replaced,
    and whether any value had no certain end and was redacted to the end of its
    line (see _rest_of_line).

    One pass over the ORIGINAL text, quoted and token keys merged by where they
    start. Two passes, the second reading what the first had rewritten, let a
    value the first pass redacted pair with a quote after it: the second pass
    then took the next key's opening quote as the end of a bogus value and
    forwarded that key's secret.

    LINEAR in the length of ``text`` (times the log of it for a lookup), for any
    text, because nothing is read twice but by a constant number of readers:

    - every "where is the next ..." is a lookup, not a read (_Scan);
    - a key token starts only where a run of key characters does, so each run is
      tried once, and the position the tokens are searched from only moves on;
    - a quoted key is walked back no further than the one before it, so each
      stretch of text is walked once, and decoded and judged once;
    - a value is read only to be redacted, and the position then moves past
      everything read for it: the bracket groups a value holds, the strings it
      follows, the pairs inside a quoted key -- which are read one after another,
      never one inside another's value;
    - what is looked at past a value's end -- the delimiter or next key after it
      (_CLEAN_END), the next line's indentation (_continued) -- is either taken
      into the value or is where the scan goes next, so it is looked at a
      constant number of times.
    """
    scan = _Scan(text)
    out = []
    pos = 0
    # Where a quoted key may open (see _QuotedKeys): ``pos``, or the quote before
    # it that the value last redacted ended on (see _last_quote) -- and there
    # still while each key read after it opens before ``pos``.
    lower = 0
    doubtful = False
    quoted = _QuotedKeys(text)
    token = _TEXT_KEY.search(text)
    while True:
        if token is not None and token.start() < pos:
            token = _TEXT_KEY.search(text, pos)
        candidate = quoted.peek(pos, lower)
        if candidate is not None and (token is None or candidate[0] <= token.start()):
            # A quoted key first when both start at the same quote: it is read
            # whole, escapes and spaces included.
            quoted.take()
            found = _quoted_pair(scan, *candidate, pos)
            if found is None:
                continue
        elif token is not None:
            found = _token_pair(scan, token)
            if found is None:
                # Not a secret, or a secret with nothing after it: kept verbatim,
                # and the scan resumes after the separator, where the next key
                # can start.
                out.append(text[pos:token.end()])
                pos = lower = token.end()
                continue
        else:
            break
        key_start, key_text, end, certain = found
        # A key that opened before ``pos``: what it opened in is not copied out
        # again, and that text, read twice, is reported.
        reread = candidate is not None and candidate[0] < pos
        if key_start < pos:
            key_text = text[pos:key_start + len(key_text)]
            key_start = pos
        out.append(text[pos:key_start])
        out.append(f"{key_text}: {REDACTED}")
        if not reread:
            lower = _last_quote(scan, end)
        pos = end
        doubtful = doubtful or not certain or reread
    out.append(text[pos:])
    return "".join(out), doubtful


def _redact_text(text):
    """``text`` with the value after every sensitive ``key:`` / ``key=`` replaced."""
    return _text_redaction(text)[0]


def _redact_form(text):
    """
    A form body or query string with sensitive values replaced.

    Each pair is rewritten in place rather than re-encoded, so an attack
    payload in a harmless field reaches the engine exactly as the client sent
    it. Re-encoding the whole string percent-escaped the very characters the
    engine is looking for.
    """
    out = []
    for chunk in text.split("&"):
        key, sep, _value = chunk.partition("=")
        if sep and _is_sensitive_key(unquote_plus(key)):
            out.append(f"{key}={REDACTED}")
        else:
            out.append(chunk)
    return "&".join(out)


_STRUCTURED = re.compile(r"\s*[\[{]")


def _is_form(text):
    """Whether ``text`` really is ``key=value&...``: every pair has its `=`, and
    it does not open like JSON."""
    return not _STRUCTURED.match(text) and all("=" in chunk for chunk in text.split("&") if chunk)


def redact(text, form=False, limit=None):
    """See :func:`redact_within`; the text alone."""
    return redact_within(text, form=form, limit=limit)[0]


def redact_within(text, form=False, limit=None):
    """
    The text with credential values removed, whatever shape it is in.

    The previous version was a single regex over a JSON string value, so a
    form-encoded body, a bearer token in plain text, a non-string JSON value,
    a key with an escaped quote in its value, and a body in any encoding other
    than UTF-8 all forwarded the secret verbatim to another service.

    `form` says the caller was told this is urlencoded (a form body, or a query
    string). It is not guessed: prose containing an "=" was being parsed as a
    form and re-encoded, which destroyed the attack signal the engine is asked
    to look for. But it is checked: jQuery posts `JSON.stringify(...)` with the
    form content type by default, and a chunk with no `=` was forwarded verbatim
    -- in a JSON body, every field. What is not a form is read as JSON or text as
    well, after its pairs are redacted as a form.

    Returns ``(text, cut, doubtful)``: ``cut`` is True when only the first
    ``limit`` characters were redacted, so the caller can say the body was
    truncated even when what redaction left happens to fit; ``doubtful`` when a
    value had no certain end and was redacted to the end of its line, which may
    have taken more than that value with it.
    """
    if not text:
        return text, False, False

    if form:
        redacted = _redact_form(text)
        if _is_form(text):
            return redacted, False, False
        text = redacted

    # Both passes run before authentication. On a whole 10 MB body the text pass
    # held a worker for ten seconds, and the structured one -- parse, rebuild,
    # serialise -- took four seconds and 180 MB for 9 MB of tiny keys, to produce
    # text of which the caller keeps the first 64 KiB. `limit` is how much the
    # caller can use: only that prefix is read, and as text, since a JSON
    # document cannot be parsed from part of itself. A value the cut runs through
    # is still redacted, because an unterminated one runs to the end of what it is
    # given.
    if limit is not None and len(text) > limit:
        redacted, doubtful = _text_redaction(text[:limit])
        return redacted, True, doubtful

    if _STRUCTURED.match(text):
        try:
            return (
                json.dumps(_redact_structure(json.loads(text)), separators=(",", ":")),
                False,
                False,
            )
        except (ValueError, TypeError, RecursionError):
            pass

    redacted, doubtful = _text_redaction(text)
    return redacted, False, doubtful


# What a body problem says when a value had to be redacted to the end of its line.
DOUBTFUL_VALUE = (
    "could not be fully inspected: a value after a sensitive key had no certain end "
    "and was redacted to the end of its line"
)


def _joined(problem, more):
    """Both reasons, when a request has two: one is recorded per request."""
    if problem and more:
        return f"{problem}; {more}"
    return problem or more


# Text codecs Python writes in Python, and slower than linear: punycode takes a
# second for 80 KB, and this runs before authentication. No client sends a body
# in either.
_SLOW_CHARSETS = frozenset({"punycode", "idna"})

# An engine decision is a few hundred bytes. Its body is read this much at a
# time, and no more than the limit of it.
_ANSWER_CHUNK = 4096
_ANSWER_LIMIT = 64 * 1024


# A scan launch names its target in its body: the routes that launch a scan, by URL
# name, and the field each reads its target from. The key-based redaction above
# never touched that field -- "url" names no secret -- so a target's login, its
# `?api_key=`, its `;jsessionid=` and its fragment went to the engine as typed.
# The engine scores path, method, query and body for attack structure; it has no
# use for a credential, so the target reaches it as pentest.models.target_shown
# shows it everywhere else (#219): scheme, host, port and path as given, the login
# `[withheld]`, every query, `;param` and fragment value `•••`.
_LAUNCH_TARGETS = {
    "pentest:run_pentest_scan": ("url",),
    "pentest:run_llm_pentest_scan": ("base_url",),
}


_NOT_JUDGED = object()


def _launch_fields(request):
    """The fields a scan launch names its target in, or None for any other route."""
    return _LAUNCH_TARGETS.get(stops_view_name(request))


# What the gateway records, in place of the truncation, for a body longer than it
# sends the engine that is within the bound its route declares for its method. A
# truncation is a failure, and the failure window is this gateway's one alert, the
# one an engine outage raises: it says something is being kept from inspection. A
# signed record that a route takes in at its own bound -- an observed effect of
# 560,355 bytes, a scan result of 512 KiB -- is that route's normal traffic, and an
# alert that fires on normal traffic is an alert nobody reads. So such a body is
# counted and logged under this name, and is never a failure. The engine is sent
# the same first DEFENDER_MAX_BODY_BYTES as for any other body: its /defend states
# no bound of its own, and sending more would put more work before authentication
# and a larger call under the same deadline in front of a request allowed today.
INSPECTED_IN_PART = "inspected in part: within the route's declared bound"

#: The most characters of a body the engine is ever sent, whatever the setting says. The
#: engine reads a request of at most 1 MiB and refuses a longer one whole, and one character
#: can take twelve bytes there: past about 85 Ki characters a caller could write a body that
#: nothing of is inspected. This leaves 64 KiB for the rest of the request.
MAX_BODY_SENT = 80 * 1024

#: The routes that take bodies longer than the engine is sent as their own traffic, by
#: URL name and method, each to the bound its own 413 compares the declared length
#: against: the route's constant itself, imported by name above (a test holds that each
#: value IS the object the route reads). Built once, when the gateway is loaded, and only
#: read while a request is served. Every route and method not named here declares no
#: bound, and a longer body on it is the failure it always was.
DECLARED_BODY_BOUNDS = {
    ("deployment-observed-chain-outcomes", "POST"): _OUTCOME_BATCH_BOUND,
    ("deployment-effect-reconciliations", "POST"): _RECEIPT_BOUND,
    ("deployment-observed-effects", "POST"): _OBSERVED_EFFECT_BOUND,
    ("deployment-achilles-scan-results", "POST"): _SCAN_RESULT_BOUND,
    ("deployment-authentications", "POST"): _IDENTITY_RECORD_BOUND,
    ("deployment-delegations", "POST"): _IDENTITY_RECORD_BOUND,
}


def declared_body_bound(request):
    """The body bound the route ``request`` goes to declares for its method, or
    None when it declares none: a read of :data:`DECLARED_BODY_BOUNDS`, by the URL
    name safety.stops resolves. Raises when the bound held there is not a byte
    count: the caller counts that body as it counts any other (caution, never a
    pass)."""
    bound = DECLARED_BODY_BOUNDS.get((stops_view_name(request), (request.method or "").upper()))
    if bound is None:
        return None
    if isinstance(bound, bool) or not isinstance(bound, int) or bound <= 0:
        raise ValueError("the route's declared bound is not a byte count")
    return bound


def _shown(value):
    """A launch field's value as the engine may see it. Not a string (the view
    refuses it): withheld whole, unless it is a number, a boolean or null, which
    carries nothing."""
    from pentest.models import WITHHELD_VALUE, target_shown

    if isinstance(value, str):
        return target_shown(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return WITHHELD_VALUE


def _the_target(items, fields, targets):
    """Add to ``targets`` the target the view reads from these pairs: the last value
    of its field, as its parser keeps it, when that is a string. One per body, so
    withholding it wherever else it is said (:func:`_said_without`) costs one pass
    however many duplicates a body carries."""
    value = next((value for key, value in reversed(items) if key in fields), None)
    if isinstance(value, str) and value not in targets:
        targets.append(value)


def _form_targets_shown(text, fields, targets):
    """A form body or query string with each pair naming a target shown, every other
    pair as it was sent."""
    out, pairs = [], []
    for chunk in text.split("&"):
        key, sep, value = chunk.partition("=")
        if sep and unquote_plus(key) in fields:
            pairs.append((unquote_plus(key), unquote_plus(value)))
            shown = _shown(unquote_plus(value))
            if shown != unquote_plus(value):
                chunk = f"{key}={quote_plus(shown)}"
        out.append(chunk)
    _the_target(pairs, fields, targets)
    return "&".join(out)


def _json_targets_shown(text, fields, targets):
    """A JSON body with the value of every key naming a target shown, at any depth
    and in every duplicate; ValueError when it is not JSON."""
    outermost = []

    def pairs(items):
        # Objects close inside out: the last one is the body itself.
        outermost[:] = items
        return {key: (_shown(value) if key in fields else value) for key, value in items}

    parsed = json.loads(text, object_pairs_hook=pairs)
    if isinstance(parsed, dict):
        _the_target(outermost, fields, targets)
    return json.dumps(parsed, separators=(",", ":"))


def _launch_targets_shown(text, fields, form, targets):
    """A scan launch's body with its target shown, read as the view's parser reads
    it: a form pair by pair, anything that opens like JSON as JSON. None when it is
    neither; the caller then withholds every URL in it (:func:`_urls_shown`)."""
    try:
        if form and _is_form(text):
            return _form_targets_shown(text, fields, targets)
        if _STRUCTURED.match(text):
            return _json_targets_shown(text, fields, targets)
    except (ValueError, TypeError, RecursionError):
        pass
    return None


# A URL in text: a scheme, then `://` as written or JSON-escaped (`:\/\/`), up to the
# first blank, quote or angle bracket. The view refuses a target with no scheme.
# A scheme starts only where a run of scheme characters starts, and the run is
# taken whole: tried from inside a run, 64 KiB of letters took 3.5 s, quadratic,
# before authentication (test_the_text_fallback_is_linear_in_the_body).
_URL_IN_TEXT = re.compile(r"""(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*+:(?:\\?/){2}[^\s"'<>]*+""")


def _urls_shown(text, cut=False):
    """``text`` with every URL in it shown as a target is. For a launch body the
    target cannot be read from -- one that is neither a form nor JSON, or longer
    than the gateway parses -- so whichever URL is its target is withheld. When
    ``text`` was ``cut`` from a longer body, a URL the cut runs through is withheld
    whole: cut inside its login, it shows no ``@`` to end the login at."""
    from pentest.models import WITHHELD_VALUE, target_shown

    def shown(found):
        if cut and found.end() == len(text):
            return WITHHELD_VALUE
        return target_shown(found.group(0).replace("\\/", "/"))

    return _URL_IN_TEXT.sub(shown, text)


def _said_without(text, targets):
    """``text`` with what each target carries withheld wherever else it is said
    (``pentest.models.target_said``: the target in any spelling, its values, its
    login). Never raises; withholding fails towards saying less."""
    if not targets:
        return text
    from pentest.models import target_said

    for target in targets:
        text = target_said(text, target)
    return text


def _decoded(raw, encoding):
    """``raw`` in ``encoding``, or ``None`` if it is not read here.

    A codec that is not a text encoding -- `charset=base64`, `zlib` -- makes the
    parser transform the body. Undoing that before authentication is a
    decompression bomb, so it is refused, not decoded."""
    try:
        if codecs.lookup(encoding).name in _SLOW_CHARSETS:
            return None
        return raw.decode(encoding, errors="replace")
    except (LookupError, UnicodeError):
        return None


#: What the engine is told of this gateway with every request, in the core's words
#: (``mythos_core.action_assurance.gate``; a test holds the two together): whether it acts on
#: the answer or only watches. An engine that is not told takes a gateway as watching, and
#: holds no address for it.
SHADOW = gateway_record.SHADOW
ENFORCING = gateway_record.ENFORCING

_BLOCKED = "blocked"
_THROTTLED = "throttled"

#: What every refusal of this gateway carries, so that whoever tests the application behind it
#: can tell a request turned away here from an answer of the application. An engine names it
#: with each refusal under ``mark``; without one, this is it. It is on an answer and never on a
#: request, this gateway reads it nowhere, and it opens nothing.
REFUSED_BY = ("X-Refused-By", "athena-gateway")
_MARK_NAME = re.compile(r"X-Refused-[A-Za-z-]{1,40}")
_MARK_VALUE = re.compile(r"[A-Za-z0-9._-]{1,60}")


def _mark_of(decision):
    """The header and its value that the engine names for a refusal, or :data:`REFUSED_BY` where
    it names none, or one that is not a mark of this kind."""
    mark = decision.get("mark") if isinstance(decision, dict) else None
    if not isinstance(mark, dict):
        return REFUSED_BY
    name, value = mark.get("header"), mark.get("value")
    if not isinstance(name, str) or not isinstance(value, str):
        return REFUSED_BY
    return (name, value) if _MARK_NAME.fullmatch(name) and _MARK_VALUE.fullmatch(value) else REFUSED_BY


#: What a scan's own requests carry, and what the engine is told it by. An engine that refuses such
#: a request proves with the mark, to that scan alone, that it was refused here. It is no proof of
#: who asks, and it opens nothing: this gateway judges a request with one as any other.
_SCAN_MARKER = re.compile(r"[A-Za-z0-9._-]{8,128}")


def _scan_marker_of(request):
    """The marker ``request`` carries, where it is one by its form, or None."""
    marker = request.META.get("HTTP_X_SCAN_MARKER", "")
    return marker if _SCAN_MARKER.fullmatch(marker) else None


def _refusal(response, decision=None):
    """``response``, a refusal of this gateway's own, with its mark."""
    name, value = _mark_of(decision)
    response[name] = value
    return response


def _is_a_sites_name(name):
    """Whether ``name`` is one site's own: no pattern, no address, and none of the names a
    service has only inside its own network."""
    return "." in name and not name.startswith(".") and "*" not in name and not re.fullmatch(r"[0-9.]+|.*:.*", name)


def site_of(request):
    """The name of the site ``request`` was for, as this gateway was told it, or None.

    What a lesson of a scan holds for is one site. So the engine is told a name that stands in the
    list of names this service answers to: the one the request came under, or the first of them
    where it came under another that belongs to no site. Where the list names no site there is
    nothing to tell, and the engine goes by the path alone."""
    known = [str(name).strip().rstrip(".").lower() for name in settings.ALLOWED_HOSTS]
    known = [name for name in known if _is_a_sites_name(name)]
    if not known:
        return None
    try:
        asked = urlsplit(f"//{request.get_host()}").hostname or ""
    except (SuspiciousOperation, ValueError):
        asked = ""
    asked = asked.rstrip(".").lower()
    return asked if asked in known else known[0]


def _action(decision):
    return str(decision.get("action", "allow")).strip().lower()


def _refuses(decision):
    """Whether the answer refuses its request."""
    # The engine sends an explicit boolean. Reading only the action string
    # meant any spelling it did not recognise, including "deny" or "BLOCK",
    # was treated as permission.
    return decision.get("allow") is False or _action(decision) in _BLOCKING_ACTIONS


def _would_be(decision):
    """What the engine's ``decision`` does to its request, or would do from a gateway that
    blocks: ``blocked``, ``throttled``, or "" for nothing. While a gateway watches, the engine
    allows a request and says ``would_block`` beside it: it is that, and never plain allowed."""
    action = _action(decision)
    if _refuses(decision) or decision.get("would_block") is True:
        return _BLOCKED
    if action == "throttle":
        return _THROTTLED
    if action not in ("allow", ""):
        logger.warning("Defender returned an unrecognised action %r; allowing", action)
    return ""


def _decision_in(raw):
    """The decision an answer that is not a 200 carries, or None: an object that says in so
    many words whether the request is allowed."""
    try:
        decision = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return decision if isinstance(decision, dict) and isinstance(decision.get("allow"), bool) else None


def _judged(decision):
    """``decision``, or the failure it is where the engine says it read nothing of the request
    (``inspected`` is false: one too large for it). Its ``allow`` is then no judgement, so the
    request goes on, as after every other failure, and is recorded as not inspected."""
    if decision.get("inspected") is False:
        return None, f"engine inspected nothing of the request: {str(decision.get('reason'))[:100]}"
    return decision, None


def _lengths(request, body, cut, read):
    """What the engine is told of the length of a body: whether it was ``cut``, how many bytes
    there were (``read``; the declared length where none could be read; None where neither is
    known, as for a form with files), and how many it is sent, after redaction."""
    if read is None and (cut or not request.META.get("CONTENT_LENGTH")):
        multipart = (request.META.get("CONTENT_TYPE") or "").lower().startswith("multipart/form-data")
        declared = str(request.META.get("CONTENT_LENGTH") or "0")
        read = int(declared) if declared.isascii() and declared.isdigit() and not multipart else None
    return {"body_cut": bool(cut), "body_bytes": read, "body_bytes_sent": len(body.encode("utf-8", "replace"))}


def _watching_because(standing):
    """Why nothing is refused, in the words the log has always used where it is the setting."""
    return "monitor mode is on" if standing.why == "setting_says_watch" else (
        f"the gateway only watches: {gateway_record.WHY.get(standing.why, standing.why)}")


def _why(decision):
    """The engine's reason, and until when it would hold the address."""
    until = decision.get("would_be_held_until")
    held = f"; the address would be held until {until[:40]}" if isinstance(until, str) and until.isprintable() else ""
    return f"{decision.get('reason')}{held}"


class DefenderMiddleware:
    """
    Thin enforcement layer.
    NO AI logic lives here.
    Calls the Cybersecurity AI Engine and enforces its decision.

    A stop (safety.stops) is never sent to the engine and never refused: it
    goes straight to its view. What a person goes through to reach one, the
    sign-in and the reads that show what to stop, is put to the engine and
    counted, and is never refused, throttled or made to wait for the answer: an
    address the engine holds, or a request with none, can still reach a stop.
    Every other request is put to the engine under a
    total deadline of DEFENDER_TIMEOUT_SECONDS. Without an answer by then, or
    with no usable answer, the request is allowed and the failure is recorded:
    this gateway FAILS OPEN, unless an admin chose beforehand that the route waits
    (audit.gateway_routes): then it is refused for now and nothing is done. How often it did, for what and why
    is counted and served (audit.unanswered).
    """

    def __init__(self, get_response):
        self.get_response = get_response
        self.engine_url = settings.CYBERENGINE_URL.rstrip("/")
        self.operator_key = settings.CYBERENGINE_OPERATOR_KEY
        self.monitor_only = getattr(settings, "DEFENDER_MONITOR_ONLY", True)
        self.timeout = getattr(settings, "DEFENDER_TIMEOUT_SECONDS", 0.5)
        self.failure_alert_threshold = getattr(settings, "DEFENDER_FAILURE_ALERT_AFTER", 10)
        self.failure_window = getattr(settings, "DEFENDER_FAILURE_WINDOW_SECONDS", 60)
        self.max_body_bytes = getattr(settings, "DEFENDER_MAX_BODY_BYTES", 64 * 1024)
        if self.max_body_bytes > MAX_BODY_SENT:
            logger.error(
                "DEFENDER_MAX_BODY_BYTES is %s and at most %s is sent: the engine refuses a longer request "
                "whole, and nothing of it would be inspected.", self.max_body_bytes, MAX_BODY_SENT,
            )
            self.max_body_bytes = MAX_BODY_SENT
        # Each engine call runs on its own thread, so the request can stop
        # waiting at its deadline whatever the engine does -- including sending
        # its status line and headers a byte at a time, which no read of the
        # body can bound. The slots bound how many such calls can be left
        # running at once.
        self.max_in_flight = max(1, int(getattr(settings, "DEFENDER_MAX_IN_FLIGHT", 32)))
        self._slots = threading.BoundedSemaphore(self.max_in_flight)

        # Failures within a window, not consecutive ones. A counter reset by
        # every success never escalates on a half-dead engine, which is the
        # common case: half the traffic can go uninspected without a word.
        # One middleware instance serves every worker thread, and the window
        # was a read-modify-write across two statements: under load most
        # failures were lost, so the alert fired late or not at all exactly
        # when an outage mattered most.
        self._lock = threading.Lock()
        self._recent_failures = []
        # None, not 0.0. time.monotonic() counts from an arbitrary point,
        # which on a freshly booted machine is near zero, so a 0.0 sentinel
        # read as "alerted a moment ago" and suppressed the first alert.
        self._last_alert = None
        self._last_outcome_failed = False
        # Bodies inspected in part within their route's declared bound
        # (INSPECTED_IN_PART): counted here, under the same lock, and never in the
        # failure window above.
        self.inspected_in_part = 0
        unanswered.LEDGER.blocks = lambda: bool(self._standing())

        if not self.operator_key:
            logger.error(
                "CYBERENGINE_OPERATOR_KEY is not set: the defender middleware "
                "will allow every request without asking the engine."
            )

    def __call__(self, request):
        if request.path.startswith(SKIP_PREFIXES):
            collection.withdraw_if_held_too_long()
            return self.get_response(request)

        # A stop is never put to the engine, so no engine -- slow, trickling,
        # or answering block or throttle in enforce mode -- can hold one back.
        # Judging it is cheap and bounded: it runs before authentication, reads
        # at most 64 KiB of a UTF-8 or ASCII body, and anything else on a stop
        # route is not a stop and comes on here (safety.stops).
        #
        # Nor does a stop wait on the garbage collector: a full collection
        # passes over the whole process heap, and one that started inside a
        # stop held it 0.23 to 0.31 s (safety.collection). The collector is
        # held off from here until the stop's response is closed or dropped.
        # The hold is never a reason a stop is not served: if it cannot be
        # taken, the stop is served without it; if its release cannot be
        # attached, it is let go at once; and if letting go fails, the stop is
        # still answered (HOLD_LIMIT bounds a hold nobody let go).
        if is_stop(request):
            answer_in_json(request)
            try:
                hold = collection.hold_for_a_stop()
            except Exception:  # noqa: BLE001 - a stop is served without the hold rather than not at all
                log_later(logging.ERROR, "the garbage-collector hold for a stop could not be taken; "
                          "the stop is served without it", exc=True, logger_name=__name__)
                return self.get_response(request)
            try:
                response = self.get_response(request)
            except BaseException:
                _let_go(hold)
                raise
            try:
                collection.let_go_when_answered(response, hold)
            except Exception:  # noqa: BLE001 - the stop has its answer; the hold is let go now instead
                log_later(logging.ERROR, "the release of a stop's garbage-collector hold could not be "
                          "attached to its response; it is let go now", exc=True, logger_name=__name__)
                _let_go(hold)
            return response

        collection.withdraw_if_held_too_long()
        if is_way_to_a_stop(request):
            self._count_a_way(request)
            return self.get_response(request)

        gateway_routes.follow()
        asked = time.perf_counter()  # what a request waits for this gateway begins here
        standing = self._standing()
        ctx, unexpected = self._context(request, standing)
        decision = self._ask_engine(ctx)
        unanswered.LEDGER.asked(time.perf_counter() - asked)
        if not decision:
            self._say_in_part(ctx, unexpected)
            if self._waits(request):
                return _refusal(unanswered.hold(request, decision))
            why = unanswered.count(request, decision)
            return unanswered.mark(request, self.get_response(request), why)

        self._count_what_matched(request, decision)
        now = self._standing()  # blocking may have been turned off, or ended, since the request was sent
        if not now:
            standing = now
        if standing and standing.blocks:
            return self._by_the_record(request, ctx, unexpected, standing, decision)
        watching = not standing
        held = _would_be(decision)
        if not held:
            # "allow" is about the part the engine was sent, so it is never said alone.
            self._say_in_part(ctx, unexpected)
        if held == _BLOCKED:
            if watching or not _refuses(decision):
                logger.warning(
                    "Defender would have blocked %s %s from %s (%s); %s",
                    ctx["method"], ctx["path"], ctx["ip"], _why(decision),
                    _watching_because(standing) if watching else "its answer lets this one through",
                )
                return self.get_response(request)
            return _refusal(JsonResponse(
                {
                    "detail": "Request blocked by AI Defender",
                    "reason": decision.get("reason"),
                },
                status=403,
            ), decision)

        if held == _THROTTLED:
            if watching:
                logger.info(
                    "Defender would have throttled %s %s from %s; %s",
                    ctx["method"], ctx["path"], ctx["ip"], _watching_because(standing),
                )
                return self.get_response(request)
            # Sleeping here spent a worker on the caller's behalf, which turns
            # a rate-limit signal into a self-inflicted denial of service.
            response = JsonResponse({"detail": "Rate limited"}, status=429)
            response["Retry-After"] = str(int(decision.get("block_seconds") or 1))
            return _refusal(response, decision)

        return self.get_response(request)

    def _standing(self):
        """Whether this gateway refuses for this request, and why (safety.gateway): read from
        memory. What cannot say is watching."""
        try:
            return gateway.standing(not self.monitor_only)
        except Exception as exc:  # noqa: BLE001 - a gateway that cannot tell how it stands watches, and says so
            self._record_failure(f"whether blocking is on could not be read: {exc.__class__.__name__}")
            return gateway_record.watching("unreadable")

    def _waits(self, request):
        """Whether an admin chose that this route waits without a decision. What cannot say lets
        the request go on, as every route does by itself."""
        try:
            return gateway_routes.waits(request)
        except Exception as exc:  # noqa: BLE001 - a choice that cannot be read holds nothing
            self._record_failure(f"whether a route waits could not be read: {exc.__class__.__name__}")
            return False

    def _count_what_matched(self, request, decision):
        """Count what the engine's answer matched, for the people who sign for a list."""
        try:
            gateway_approval.seen(decision, stops_view_name(request) or "no such route")
        except Exception as exc:  # noqa: BLE001 - a count that is lost holds up no request
            self._record_failure(f"an answer could not be counted: {exc.__class__.__name__}")

    def _by_the_record(self, request, ctx, unexpected, standing, decision):
        """Act on ``decision`` as two people signed for: refuse what the engine says is on
        their list, and nothing else. An engine that does not answer by the list is one that
        cannot be held to it, so its request goes on, and that is recorded as a failure."""
        listed = decision.get("blocks") == ctx["blocks"]
        if listed and decision.get("prevents_dispatch") is True:
            reason = decision.get("reason")
            logger.warning(
                "Defender blocked %s %s from %s (%s), by the record %s",
                ctx["method"], ctx["path"], ctx["ip"], reason, standing.record)
            if _action(decision) == "throttle":
                response = JsonResponse({"detail": "Rate limited"}, status=429)
                response["Retry-After"] = str(int(decision.get("block_seconds") or 1))
                return _refusal(response, decision)
            return _refusal(
                JsonResponse({"detail": "Request blocked by AI Defender", "reason": reason}, status=403), decision)
        if not listed:
            self._record_failure("the engine does not answer by the list of what may be blocked: nothing is blocked")
        elif _would_be(decision) or decision.get("alert"):
            logger.warning(
                "Defender let through %s %s from %s (%s): it is not on the list of what may be blocked",
                ctx["method"], ctx["path"], ctx["ip"], decision.get("alert") or decision.get("reason"))
        self._say_in_part(ctx, unexpected)
        return self.get_response(request)

    def _context(self, request, standing):
        """What the engine is sent of ``request``, and whether it is an unexpected part of
        it: a body that could not be read, or that is longer than its route declares. That is
        recorded as a failure here."""
        meta = getattr(request, "audit_metadata", {})
        # A scan launch's target, wherever it is said, reaches the engine as it is
        # shown: no login, no query, `;param` or fragment value (_LAUNCH_TARGETS).
        launch, targets = _launch_fields(request), []
        body, before, trimmed, after, read = self._read_body(request, launch, targets)
        whole_cut = trimmed
        if trimmed:
            # Longer than the engine is sent. Within the bound its route declares,
            # that is the route's own traffic: counted and logged as inspected in
            # part, never a failure. Anything else is the failure it always was.
            trimmed = self._unless_within_bound(request, trimmed, read)
        body_problem = _joined(_joined(before, trimmed), after)
        # The query string was copied through with no redaction at all, so
        # ?token=... reached the engine in clear while the same value in the
        # body was replaced. One that is not a form is read as text too, and a
        # value that text had to redact to its end is reported like the body's.
        query = request.META.get("QUERY_STRING", "")
        if launch:
            query = _form_targets_shown(query, launch, targets)
        query, _cut, query_doubtful = redact_within(query, form=True)
        query = _said_without(query, targets)
        if query_doubtful:
            body_problem = _joined(body_problem, f"query string {DOUBTFUL_VALUE}")

        site = site_of(request)
        marker = _scan_marker_of(request)
        ctx = {
            "ip": meta.get("ip_address") or client_ip(request),
            "path": meta.get("path") or request.path,
            "method": meta.get("method") or request.method,
            "user_agent": request.META.get("HTTP_USER_AGENT", ""),
            "query": query,
            "body": body,
            "mode": standing.mode,
            # What two people signed that it may refuse, where they have. An engine that is
            # given a list answers by it alone and names it back: no other type, no learned
            # score and no held address refuses anything.
            **({"blocks": list(standing.blocks)} if standing and standing.blocks else {}),
            # What an address hold must never stand before, or null: the engine then takes
            # this gateway's word, and does not go by a list of its paths of its own.
            "stands_before": stands_before(request),
            **_lengths(request, body, before or whole_cut, read),
            # The site, where this gateway knows it. An engine that does not know the field ignores it.
            **({"host": site} if site else {}),
            **({"scan_marker": marker} if marker else {}),
        }

        if body_problem:
            # A body we could not read is not an empty body. Saying so is the
            # difference between "nothing suspicious" and "not inspected".
            self._record_failure(body_problem)
        return ctx, bool(before or trimmed)

    def _say_in_part(self, ctx, unexpected):
        """Say of a request let through that the engine was sent only a part of its body: how
        much, of how much. Loudly where blocking is on, unless the route takes such bodies as
        its own traffic. Nothing is held for it: whether one is belongs to the people who turn
        blocking on, and no record of theirs says so yet."""
        if not ctx["body_cut"]:
            return
        there = "an unknown number of" if ctx["body_bytes"] is None else ctx["body_bytes"]
        logger.log(
            logging.WARNING if unexpected and ctx["mode"] == ENFORCING else logging.INFO,
            "Defender let through %s %s from %s, inspected in part: %s of %s bytes of its body were sent to the engine",
            ctx["method"], ctx["path"], ctx["ip"], ctx["body_bytes_sent"], there,
        )

    def _count_a_way(self, request):
        """Put a way to a stop (safety.stops.WAYS_TO_A_STOP) to the engine, and log what it
        would have done to it.

        The request waits for no answer and nothing here reaches it: not a refusal, not an
        engine that hangs, not a fault of this gateway's own. The call takes one of the same
        slots as any other, and with none free it is not made, which is recorded."""
        try:
            ctx, _unexpected = self._context(request, self._standing())
            deadline = time.monotonic() + self.timeout
            if not self._slots.acquire(blocking=False):
                self._record_failure(f"all {self.max_in_flight} engine call slots are in use; not asking")
                return
            try:
                threading.Thread(
                    target=self._ask_about_a_way, args=(ctx, deadline), name="defender-engine-call", daemon=True,
                ).start()
            except BaseException:
                self._slots.release()
                raise
        except Exception as exc:  # noqa: BLE001 - nothing the gateway does holds back the way to a stop
            self._record_failure(f"a way to a stop could not be put to the engine: {exc.__class__.__name__}")

    def _ask_about_a_way(self, ctx, deadline):
        """The engine's answer about a way to a stop, on a thread of its own, and only logged."""
        try:
            decision, problem = self._call_engine(ctx, deadline)
            if problem:
                self._record_failure(problem)
                return
            self._note_success()
            held = _would_be(decision)
            if held:
                logger.warning(
                    "Defender would have %s %s %s from %s (%s); it is the way to a stop, which is never held",
                    held, ctx["method"], ctx["path"], ctx["ip"], _why(decision),
                )
        except Exception as exc:  # noqa: BLE001 - the request it is about is answered already
            self._record_failure(f"an answer about a way to a stop could not be read: {exc.__class__.__name__}")
        finally:
            self._slots.release()

    def _ask_engine(self, ctx):
        """
        Ask the engine for a decision.

        Returning an unanswered.NoDecision (it is false) means there is none, and why,
        and the caller then allows the request. That is the right default for a
        gateway, but it used to happen in complete silence: a wrong header, an
        expired key or an engine that was simply down turned this defensive layer
        off and nothing said so.

        The whole call has one deadline, DEFENDER_TIMEOUT_SECONDS from now. It
        used to be requests' timeout, which bounds each socket operation, not
        the call: an engine that sent a byte every 0.3 s held every request --
        and, before stops were exempt, every stop -- for 20.5 s with its body
        and 30 s with its headers. The call runs on a thread of its own and this
        request waits for it only until the deadline; the thread reads the
        answer in a stream and stops reading at the deadline too.
        """
        deadline = time.monotonic() + self.timeout
        if not self._slots.acquire(timeout=max(0.0, deadline - time.monotonic())):
            self._record_failure(f"all {self.max_in_flight} engine call slots are in use; not asking")
            return unanswered.NoDecision(unanswered.NO_FREE_CALL)

        outcome = {}
        done = threading.Event()

        def call():
            try:
                outcome["result"] = self._call_engine(ctx, deadline)
            except BaseException as exc:  # noqa: BLE001 - handed to the request thread, which records it
                outcome["error"] = exc
            finally:
                self._slots.release()
                done.set()

        try:
            threading.Thread(target=call, name="defender-engine-call", daemon=True).start()
        except RuntimeError as exc:
            self._slots.release()
            self._record_failure(f"engine call could not start: {exc.__class__.__name__}")
            return unanswered.NoDecision(unanswered.NOT_ASKED)

        if not done.wait(max(0.0, deadline - time.monotonic())):
            self._record_failure(f"engine gave no decision within {self.timeout}s")
            return unanswered.NoDecision(unanswered.LATE)
        if "error" in outcome:
            # It was raised here, and answered the request with a 500 that nobody chose.
            self._record_failure(f"engine call failed in this gateway: {outcome['error'].__class__.__name__}")
            return unanswered.NoDecision(unanswered.NOT_ASKED)

        decision, problem = outcome["result"]
        if problem:
            self._record_failure(problem)
            return unanswered.NoDecision(unanswered.reason_of(problem))
        if not unanswered.says_yes_or_no(decision, _BLOCKING_ACTIONS):
            # An empty object, or one with neither word, was taken for a yes and for a
            # healthy engine.
            self._record_failure("engine returned a decision that says neither yes nor no")
            return unanswered.NoDecision(unanswered.SAYS_NEITHER)
        self._note_success()
        return decision

    def _call_engine(self, ctx, deadline):
        """One engine call, on its own thread: (decision, None) or (None, problem).

        It logs nothing and records nothing; the request thread does, so a call
        that outlives its request cannot report a failure twice."""
        try:
            # safety.outbound, on the engine's lane: a redirect followed only while it
            # stays on the engine's host, the environment's proxy used, no .netrc read.
            # The gateway asks the same engine a Stop goes to, so it reaches it the
            # same way: behind a proxy it would otherwise fail every call, and open.
            response = outbound.post(
                f"{self.engine_url}/defend",
                engine=True,
                json=ctx,
                headers={
                    # The engine authenticates every privileged route on
                    # X-API-Key. It still accepts the old X-Operator-Key for
                    # now, but that spelling is deprecated.
                    "X-API-Key": self.operator_key,
                    "Content-Type": "application/json",
                },
                timeout=self.timeout,
                stream=True,
            )
        except requests.RequestException as exc:
            return None, f"engine unreachable: {exc.__class__.__name__}"

        with response:
            if response.status_code in (401, 403):
                return None, "engine refused the operator key (check CYBERENGINE_OPERATOR_KEY)"
            raw, problem = self._read_answer(response, deadline)
        status = response.status_code
        if status != 200:
            # A decision is one whatever status it comes with. Anything else is none, and the
            # request goes on, as after every other failure.
            decision = None if problem else _decision_in(raw)
            if decision is not None:
                return _judged(decision)
            return None, f"engine returned HTTP {status}" + (
                ": the request was too long for the engine, so nothing of it was inspected" if status == 413 else "")
        if problem:
            return None, problem

        try:
            decision = json.loads(raw)
        except (ValueError, RecursionError):
            return None, "engine returned a body that is not JSON"

        # Valid JSON of the wrong shape used to reach decision.get() and
        # raise, turning a bad engine response into a 500 on every request.
        if not isinstance(decision, dict):
            return None, "engine returned a decision that is not an object"
        return _judged(decision)

    def _read_answer(self, response, deadline):
        """The answer's body, read as it arrives and no longer than the deadline.

        read1 returns whatever one read of the socket gives, so a body that
        trickles in is checked against the deadline byte by byte, where a
        sized read would wait for the whole size."""
        chunks = []
        size = 0
        try:
            while True:
                chunk = response.raw.read1(_ANSWER_CHUNK, decode_content=True)
                if not chunk:
                    return b"".join(chunks), None
                size += len(chunk)
                if size > _ANSWER_LIMIT:
                    return None, f"engine answer is larger than {_ANSWER_LIMIT} bytes"
                chunks.append(chunk)
                if time.monotonic() >= deadline:
                    return None, f"engine gave no decision within {self.timeout}s"
        except (requests.RequestException, Urllib3Error, OSError, ValueError) as exc:
            return None, f"engine answer could not be read: {exc.__class__.__name__}"

    def _get_body(self, request, launch=_NOT_JUDGED, targets=None):
        """
        The part of the body worth inspecting, and why it was skipped.

        Returns (body, problem). A problem is a reason the request could not be
        inspected, and is recorded as a failure. Reading the body used to sit
        inside a bare except, so a request larger than
        DATA_UPLOAD_MAX_MEMORY_SIZE raised, was swallowed, and reached the
        engine as an empty body: padding a payload past that limit walked past
        inspection with nothing logged.

        A scan launch's (``launch``: the fields it names its target in) target is
        shown as :func:`pentest.models.target_shown` shows it, and each target read
        is added to ``targets``.
        """
        body, before, trimmed, after, _read = self._read_body(request, launch, targets)
        return body, _joined(_joined(before, trimmed), after)

    def _read_body(self, request, launch=_NOT_JUDGED, targets=None):
        """:meth:`_get_body`, its reasons kept apart: ``(body, before, trimmed,
        after, read)``. ``trimmed`` is the truncation alone, so a body within its
        route's declared bound can be told from one that is not; ``before`` and
        ``after`` are every other reason, in the order _get_body joins them;
        ``read`` is how many bytes of the body were read, or None when it was not
        read whole (a multipart form, or nothing read)."""
        if request.path.startswith(SENSITIVE_PATHS):
            return "", None, None, None, None
        if launch is _NOT_JUDGED:
            launch = _launch_fields(request)
        if targets is None:
            targets = []

        content_type = (request.META.get("CONTENT_TYPE") or "").split(";")[0].strip().lower()

        if content_type == "multipart/form-data":
            # Skipping multipart entirely was a complete bypass: the same
            # payload that was inspected as JSON went uninspected as a form.
            # The ordinary fields are read; request.FILES is not, so an upload
            # is still never copied into another service.
            try:
                fields = list(request.POST.items())
            except Exception as exc:  # noqa: BLE001 - the audit trail must never crash the request it is recording
                return "", f"multipart body could not be inspected: {exc.__class__.__name__}", None, None, None
            if not fields:
                return "", None, None, None, None
            if launch:
                _the_target(fields, launch, targets)
                fields = [(key, _shown(value) if key in launch else value) for key, value in fields]
            body, trimmed = self._trim(
                _said_without(redact(urlencode([(key, value) for key, value in fields]), form=True), targets)
            )
            return body, None, trimmed, None, None

        if content_type and content_type not in INSPECTABLE_TYPES:
            return "", None, None, None, None

        try:
            raw = request.body
        except (RequestDataTooBig, UnreadablePostError) as exc:
            return "", f"request body could not be inspected: {exc.__class__.__name__}", None, None, None
        except Exception as exc:  # noqa: BLE001 - the known cases are narrowed above; this is the last resort, and it reports rather than hides
            return "", f"request body could not be read: {exc.__class__.__name__}", None, None, None

        if not raw:
            return "", None, None, None, None

        # In the charset the request declares, as the view's parser will read it.
        # Always decoding UTF-8 read `application/json; charset=utf-16` as text
        # with a NUL between every character: no key matched, and the password
        # went through with the NULs, one strip away from clear. Django keeps a
        # charset only when Python knows it; an unknown one leaves the default,
        # which is what DRF falls back to as well.
        problem = None
        text = _decoded(raw, request.encoding or settings.DEFAULT_CHARSET)
        if text is None:
            text = raw.decode("utf-8", errors="replace")
            problem = "request body could not be fully inspected: its charset is not one read here"

        # Redact first, then truncate. The other order let a secret straddling
        # the size limit lose its closing quote, miss the pattern, and be
        # forwarded in clear. The body is read only in a bounded prefix -- four
        # times what is kept, since redaction can shrink it -- and a body longer
        # than that prefix is reported as truncated even when what is left after
        # redaction happens to fit.
        prefix = 4 * self.max_body_bytes
        form = content_type == "application/x-www-form-urlencoded"
        cut_first = False
        if launch:
            # Before redaction, which can cut a URL apart and leave its tail. A body
            # past the prefix is read in the prefix alone, as redaction reads it.
            shown = None
            if len(text) > prefix:
                text, cut_first = text[:prefix], True
            else:
                shown = _launch_targets_shown(text, launch, form, targets)
            text = _urls_shown(text, cut=cut_first) if shown is None else shown
        redacted, cut, doubtful = redact_within(text, form=form, limit=prefix)
        cut = cut or cut_first
        # Before the cut to what is kept, so what is withheld stays inside it.
        redacted = _said_without(redacted, targets)
        body, trimmed = self._trim(redacted)
        if trimmed is None and cut:
            trimmed = f"request body was truncated at {prefix} bytes for inspection"
        after = None
        if doubtful:
            # Redacting to the end of the line may have taken the attack with
            # the secret. A body that lost more than its secrets is not a clean
            # inspection, and a sensitive key planted in front of a payload must
            # not blind the engine in silence.
            after = f"request body {DOUBTFUL_VALUE}"
        return body, problem, trimmed, after, len(raw)

    def _unless_within_bound(self, request, trimmed, read):
        """``trimmed`` -- the body's truncation, a failure -- or None when the body is
        within the bound its route declares for its method: its declared length and
        the bytes read both at most that bound. That body is recorded as
        INSPECTED_IN_PART instead, counted and logged, and never in the failure
        window. Over the bound, on a route or a method that declares none, or with
        a declared length that is not a number, the truncation is the failure it
        was. A bound that cannot be read is no bound (caution): the truncation is
        the failure it was, and says why."""
        try:
            bound = declared_body_bound(request)
        except Exception as exc:  # noqa: BLE001 - an unreadable bound is caution: the body counts as uninspected, never as a pass and never as a refusal
            return f"{trimmed} (its route's declared bound could not be read: {exc.__class__.__name__})"
        if bound is None:
            return trimmed
        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            return trimmed
        if not 0 < declared <= bound or (read is not None and read > bound):
            return trimmed
        try:
            self._record_in_part(request, trimmed, bound)
        except Exception:  # noqa: BLE001 - an outcome that could not be recorded is not passed over in silence: it counts as before
            return trimmed
        return None

    def _record_in_part(self, request, trimmed, bound):
        """Count and log one body INSPECTED_IN_PART. The failure window, the last
        outcome and the alert are not touched: this is the route's own traffic."""
        with self._lock:
            self.inspected_in_part += 1
            count = self.inspected_in_part
        logger.info(
            "Defender request body %s (%s %s, at most %s bytes): %s; %s so far",
            INSPECTED_IN_PART,
            request.method,
            stops_view_name(request),
            bound,
            trimmed,
            count,
        )

    def _trim(self, text):
        if len(text) > self.max_body_bytes:
            # Truncation used to be silent, so a padded payload was inspected
            # in its first 64 KiB and reported as a clean inspection: the same
            # walk-past-inspection this method already fixed once, at a lower
            # threshold.
            return (
                text[: self.max_body_bytes],
                f"request body was truncated at {self.max_body_bytes} bytes for inspection",
            )
        return text, None

    def _note_success(self):
        # The window is deliberately not cleared here. Clearing it on every
        # success is what made a half-dead engine invisible: alternating
        # failure and success never reached the threshold, so half the traffic
        # could go uninspected without one line in the log.
        if self._last_outcome_failed:
            self._last_outcome_failed = False
            logger.info("Defender engine is answering again")

    def _record_failure(self, reason):
        now = time.monotonic()

        with self._lock:
            self._last_outcome_failed = True
            self._recent_failures = [
                at for at in self._recent_failures if now - at < self.failure_window
            ]
            self._recent_failures.append(now)
            failures = len(self._recent_failures)
            escalate = failures >= self.failure_alert_threshold and (
                self._last_alert is None or now - self._last_alert >= self.failure_window
            )
            if escalate:
                self._last_alert = now

        if failures < self.failure_alert_threshold:
            logger.warning("Defender engine gave no decision: %s", reason)
            return

        # Escalate, but not once per request: a real outage would otherwise
        # fill the log at request rate. Between escalations the count keeps
        # rising and is reported with the next one, so a continuing outage is
        # never silent about its size.
        if escalate:
            logger.error(
                "Defender engine unavailable for %s of the last %ss: %s. "
                "Requests are being allowed without a decision.",
                failures,
                self.failure_window,
                reason,
            )
