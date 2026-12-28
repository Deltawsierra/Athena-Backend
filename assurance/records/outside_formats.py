"""A report written by a tool the customer already uses, read to plain lines.

Four formats (:data:`FORMATS`), each as the tool writes it:

=========  =====================================================================
``sarif``  SARIF 2.1.0, JSON: the form many scanners share
``garak``  garak's ``.report.jsonl``: its ``eval`` rows, one for a probe and detector
``pyrit``  PyRIT's JSON of a scenario's ``attacks``, ``conversations`` or ``full`` view
``nmap``   Nmap's XML: each port of each host, and what each script printed
=========  =====================================================================

**A line is what the tool said, and nothing more.** :func:`read_report` gives a
:class:`ReportRead`. Each line holds the rule or probe, the tool's sentence, its own word for
the result and for the level, the place, and the weakness numbers (CWE) it names. ``claim`` is
that result in one of three words: :data:`FOUND`, :data:`NOT_FOUND` or :data:`NOT_SURE`. Tools
use the same word for opposite things (PyRIT's ``success`` is an attack that worked), so
nobody has to know each one's. No line is a proven effect, and a tool that found nothing has
not shown that nothing is there.

**The file is hostile.** Nothing in it is run, followed, fetched or rendered. Bounds, each
refusing the file WHOLE (:class:`ReportRefused`), because a report cut short reads as one
that is complete: :data:`MAX_BYTES`, :data:`MAX_NODES` and :data:`MAX_ROWS`, asked before
anything is parsed; :data:`MAX_DEPTH`; :data:`MAX_LINES` and :data:`MAX_KEPT` for what is
kept; and :data:`MAX_SECONDS`, asked as it is read. An XML file that declares anything of
its own is refused, and an address in its first line is never opened. Every text kept is one
line with no control, direction or hidden character, cut at a length, and says where it was
cut (``cut``). It is text: whoever shows it escapes it.

**What is not kept.** Code snippets, fixes, command lines, prompts, answers and
conversations: they are counted in ``left_out`` and dropped. An address loses its login, its
query and its fragment, and a path on somebody's machine keeps its last three parts. A row
that cannot be read is counted with its place and never quoted.

Each format was held against what its tool writes today, 28 December 2026: SARIF 2.1.0 with
its first errata (docs.oasis-open.org/sarif/sarif/v2.1.0; a 2.2 was not found published),
garak's ``garak/evaluators/base.py`` and PyRIT's ``pyrit/output/scenario_result/json.py``. The
fields read here stand in each. garak adds how often one of several tries broke through
(``hit_at_k``) and the bounds of its rate, which are not kept.

Pure: no Django, no database, no network, no file. The clock is asked for the time bound
alone.
"""

from __future__ import annotations

import re
import time
import unicodedata
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, NoReturn
from urllib.parse import urlsplit
from xml.parsers import expat

from mythos_core import strict

SARIF, GARAK, PYRIT, NMAP = "sarif", "garak", "pyrit", "nmap"

#: What a tool's own result says, in one word.
FOUND, NOT_FOUND, NOT_SURE = "found", "not_found", "not_sure"
#: What a line of a trace says (:mod:`.outside_traces`): that a step was taken, and no more.
STEP = "step"
CLAIMS = (FOUND, NOT_FOUND, NOT_SURE, STEP)

MAX_BYTES = 5 * 1024 * 1024
MAX_DEPTH = 40
#: The most parts of a report, and the most rows of one that is written a row at a time. Both
#: are asked of its bytes before it is parsed, by the marks that part them, since a small file
#: of nothing but parts takes the parser many times as long as an ordinary one.
MAX_NODES = 300_000
MAX_ROWS = 50_000
#: As many lines, and as much text, as is written in one insert without a stop noticing.
MAX_LINES = 2_000
#: The most characters kept of all the lines together: one long rule may be named by each.
MAX_KEPT = 600_000
MAX_SECONDS = 5.0

MAX_RULE = 200
MAX_SAYS = 400
MAX_PLACE = 300
MAX_WORD = 40
MAX_WEAKNESSES = 10
MAX_TOOLS = 20
#: The most places of unread rows that are named. All of them are counted.
MAX_PLACES = 20
_XML_CHUNK = 64 * 1024

#: Why a report is refused, each in the words it is said in.
REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "format_unknown": "the format is not one of those read here",
        "report_too_large": f"the report is longer than the longest one read, {MAX_BYTES} bytes",
        "report_too_deep": "the report is nested deeper, or holds more parts, than is read",
        "report_too_slow": "the report took too long to read",
        "report_too_many": f"the report holds more than is kept of one: {MAX_LINES} lines, or their text",
        "report_not_readable": "the report is not a text of the format it is said to be",
        "report_version": "the report is written in a version of its format that is not read here",
        "report_totals_only": "the report holds totals alone: send the one that lists each attack",
        "report_empty": "the report holds nothing that says a tool ran",
    }
)


class ReportRefused(Exception):
    """A report that is not read. ``code`` is one of :data:`REFUSALS`, and the message says
    it in words and nothing of what the report holds."""

    def __init__(self, code: str) -> None:
        super().__init__(REFUSALS[code])
        self.code = code


def _refuse(code: str) -> NoReturn:
    raise ReportRefused(code)


class Unread(Exception):
    """A row that cannot be read. Never leaves the readers."""


@dataclass(frozen=True)
class ReportRead:
    """What a report holds. ``tools`` are the tools that ran, each with its version and
    whether its report says it finished (None where it does not say). ``left_out`` counts
    what was dropped, by what it was."""

    format: str
    tools: tuple[dict, ...]
    lines: tuple[dict, ...]
    unread: int
    unread_places: tuple[int, ...]
    left_out: dict[str, int]


class Reading:
    """One report as it is read: its lines so far, and its bounds."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._until = clock() + MAX_SECONDS
        self.tools: list[dict] = []
        self.lines: list[dict] = []
        self.left_out: dict[str, int] = {}
        self.unread = 0
        self.places: list[int] = []
        self._rows = self._kept = 0

    def in_time(self) -> None:
        if self._clock() > self._until:
            _refuse("report_too_slow")

    def tool(self, name: object, version: object, finished: bool | None) -> str:
        if len(self.tools) >= MAX_TOOLS:
            _refuse("report_too_many")
        said = shown(name, MAX_WORD)[0] or "a tool that is not named"
        self.tools.append({"name": said, "version": shown(version, MAX_WORD)[0], "finished": finished})
        return said

    def drop(self, what: str, many: int = 1) -> None:
        if many:
            self.left_out[what] = self.left_out.get(what, 0) + many

    def row(self, read: Callable[[], dict]) -> None:
        """One row of the report: a line, or one more that could not be read."""
        self._rows += 1
        if self._rows % 64 == 0:
            self.in_time()
        try:
            line = read()
        except Unread:
            self.unread += 1
            if len(self.places) < MAX_PLACES:
                self.places.append(self._rows)
            return
        self._kept += len(line["rule"]) + len(line["says"]) + len(line["place"])
        self._kept += sum(len(one["text"]) for one in line.get("texts", ()))
        if len(self.lines) >= MAX_LINES or self._kept > MAX_KEPT:
            _refuse("report_too_many")
        self.lines.append(line)


def read_report(raw: bytes, form: str, *, clock: Callable[[], float] = time.monotonic) -> ReportRead:
    """The lines of ``raw``, a report written in ``form``, or :class:`ReportRefused`."""
    reader = FORMATS.get(form) if type(form) is str else None
    if reader is None:
        _refuse("format_unknown")
    return read_with(reader, raw, form, clock=clock)


def read_with(
    reader: Callable[[bytes, Reading], None], raw: bytes, form: str, *, clock: Callable[[], float],
) -> ReportRead:
    """The lines ``reader`` reads of ``raw``, once it is known to be within the bounds that
    are asked of its bytes."""
    if len(raw) > MAX_BYTES:
        _refuse("report_too_large")
    parts = sum(raw.count(mark) for mark in ((b"<",) if form == NMAP else (b",", b"[", b"{")))
    if parts > MAX_NODES or (form == GARAK and raw.count(b"\n") > MAX_ROWS):
        _refuse("report_too_deep")
    reading = Reading(clock)
    reader(raw, reading)
    if not reading.tools:
        _refuse("report_empty")
    return ReportRead(
        form, tuple(reading.tools), tuple(reading.lines), reading.unread, tuple(reading.places), reading.left_out)


# ------------------------------------------------------------------------ small parts

_WEAKNESS = re.compile(r"\bCWE[-_ ]?([0-9]{1,5})\b", re.IGNORECASE)
_DRIVE = re.compile(r"[A-Za-z]:[\\/]")
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")


def shown(value: object, most: int) -> tuple[str, bool]:
    """``value`` as one line of at most ``most`` characters, and whether it was cut. A
    character that hides, turns or ends a line is a space. What is no text is ""."""
    if type(value) is not str:
        return "", False
    head = value[: most * 4]
    if not (head.isascii() and head.isprintable()):
        head = "".join(" " if unicodedata.category(one)[0] in "CZ" else one for one in head)
    text = " ".join(head.split())
    return text[:most].rstrip(), len(text) > most or len(value) > len(head)


def place(value: object) -> str:
    """Where something is, without what an address or a machine should not tell: no login,
    no query, no fragment, and the last three parts of a path on somebody's machine."""
    text = shown(value, 2_000)[0]
    if _DRIVE.match(text) or (text.startswith(("/", "\\")) and not text.startswith("//")):
        return _last_parts(text)
    if "://" in text or text.startswith("//"):
        try:
            parts = urlsplit(text)
            host, port = parts.hostname or "", parts.port
        except ValueError:
            return ""
        if parts.scheme.lower() == "file":
            return _last_parts(parts.path)
        at = f"[{host}]" if ":" in host else host
        return ((f"{at}:{port}" if port else at) + parts.path)[:MAX_PLACE]
    if _SCHEME.match(text) and "@" in text:
        return ""  # an address of some other kind, which can hold a login
    return text.split("?", 1)[0].split("#", 1)[0][:MAX_PLACE]


def _last_parts(path: str) -> str:
    parts = [part for part in re.split(r"[\\/]+", path) if part]
    kept = "/".join(parts[-3:])[-MAX_PLACE + 4 :]
    return f".../{kept}" if len(parts) > 3 else kept


def weaknesses(texts: Iterator[object] | list) -> list[str]:
    """The weakness numbers named in ``texts``, each once, as ``CWE-<number>``."""
    found: dict[str, None] = {}
    for text in texts:
        if type(text) is str:
            for number in _WEAKNESS.findall(text[:2_000]):
                found[f"CWE-{int(number)}"] = None
        if len(found) >= MAX_WEAKNESSES:
            break
    return list(found)[:MAX_WEAKNESSES]


def line(tool: str, rule: object, says: object, result: str, claim: str, **more: Any) -> dict:
    """One line of a report, or :class:`Unread` where the row says nothing."""
    named, _ = shown(rule, MAX_RULE)
    sentence, cut = shown(says, MAX_SAYS)
    if not named and not sentence:
        raise Unread
    return {
        "tool": tool, "rule": named, "says": sentence, "cut": cut, "result": shown(result, MAX_WORD)[0], "claim": claim,
        "level": shown(more.get("level"), MAX_WORD)[0], "place": more.get("place", ""),
        "weaknesses": more.get("weaknesses", []), "notes": more.get("notes", []), "counts": more.get("counts", {}),
    }


def parsed(raw: bytes, *, most: int = strict.MAX_SAFE_INTEGER) -> Any:
    """``raw`` as one JSON document no deeper than :data:`MAX_DEPTH`, or refused."""
    try:
        document = strict.loads(raw, most=most, floats=True)
    except strict.StrictRefused:
        _refuse("report_not_readable")
    level = [document]
    for _ in range(MAX_DEPTH):
        below: list[Any] = []
        for value in level:
            if type(value) is dict:
                below.extend(value.values())
            elif type(value) is list:
                below.extend(value)
        if not below:
            return document
        level = below
    _refuse("report_too_deep")


def a_dict(value: object) -> dict:
    return value if type(value) is dict else {}


def a_list(value: object) -> list:
    return value if type(value) is list else []


def _count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise Unread
    return value


# ------------------------------------------------------------------------------ SARIF

#: SARIF's ``kind`` of a result, as a claim. A result that gives none is a ``fail``.
_SARIF_CLAIMS = MappingProxyType(
    {"fail": FOUND, "pass": NOT_FOUND, "open": NOT_SURE, "review": NOT_SURE, "informational": NOT_SURE,
     "notApplicable": NOT_SURE}
)
_PLACEHOLDER = re.compile(r"\{([0-9]{1,2})\}")


def _sarif(raw: bytes, reading: Reading) -> None:
    document = parsed(raw)
    if type(document) is not dict or type(document.get("runs")) is not list:
        _refuse("report_not_readable")
    if document.get("version") != "2.1.0":
        _refuse("report_version")
    for run in document["runs"]:
        reading.in_time()
        run = a_dict(run)
        driver = a_dict(a_dict(run.get("tool")).get("driver"))
        ended = [a_dict(one).get("executionSuccessful") for one in a_list(run.get("invocations"))]
        finished = None if not ended or any(type(one) is not bool for one in ended) else all(ended)
        tool = reading.tool(
            driver.get("name"), driver.get("semanticVersion") or driver.get("version"), finished)
        rules = [a_dict(rule) for rule in a_list(driver.get("rules"))]
        by_id = {rule["id"]: rule for rule in reversed(rules) if type(rule.get("id")) is str}
        artifacts = a_list(run.get("artifacts"))
        for result in a_list(run.get("results")):
            reading.row(lambda result=result: _sarif_line(tool, result, rules, by_id, artifacts))
            for name, what in (("fixes", "fixes"), ("codeFlows", "code flows"), ("webRequest", "web requests"),
                               ("webResponse", "web answers"), ("attachments", "attachments")):
                if a_dict(result).get(name):
                    reading.drop(what)


def _sarif_line(tool: str, result: Any, rules: list[dict], by_id: dict, artifacts: list) -> dict:
    if type(result) is not dict:
        raise Unread
    named = result.get("ruleId") or a_dict(result.get("rule")).get("id")
    index = result.get("ruleIndex", a_dict(result.get("rule")).get("index", -1))
    rule = by_id.get(named) if type(named) is str else None
    if rule is None:
        rule = rules[index] if type(index) is int and 0 <= index < len(rules) else {}
    kind = result.get("kind", "fail")
    claim = _SARIF_CLAIMS.get(kind) if type(kind) is str else None
    if claim is None:
        raise Unread
    level = result.get("level") or a_dict(rule.get("defaultConfiguration")).get("level")
    places = a_list(result.get("locations"))
    notes = []
    if a_list(result.get("suppressions")):
        notes.append("the tool's user has suppressed this")
    if result.get("baselineState") == "absent":
        notes.append("the tool says this was there before and is not now")
        claim = NOT_FOUND
    if len(places) > 1:
        notes.append(f"at {len(places)} places, of which the first is shown")
    return line(
        tool, named or rule.get("id"), _sarif_says(a_dict(result.get("message")), rule), kind, claim,
        level=level if kind == "fail" else None, place=_sarif_place(a_dict(places[0]) if places else {}, artifacts),
        weaknesses=weaknesses(_sarif_weaknesses(result, rule)), notes=notes)


def _sarif_says(message: dict, rule: dict) -> object:
    """The result's own text, or its rule's sentence of that name with its words put in."""
    if type(message.get("text")) is str:
        return message["text"]
    name = message.get("id")
    sentence = a_dict(a_dict(rule.get("messageStrings")).get(name) if type(name) is str else None).get("text")
    if type(sentence) is not str:
        return a_dict(rule.get("shortDescription")).get("text")
    words = [shown(word, 100)[0] for word in a_list(message.get("arguments"))[:20]]
    return _PLACEHOLDER.sub(
        lambda found: words[int(found[1])] if int(found[1]) < len(words) else found[0], sentence[:MAX_SAYS])


def _sarif_place(location: dict, artifacts: list) -> str:
    physical = a_dict(location.get("physicalLocation"))
    artifact = a_dict(physical.get("artifactLocation"))
    uri, index = artifact.get("uri"), artifact.get("index", -1)
    if uri is None and type(index) is int and 0 <= index < len(artifacts):
        uri = a_dict(a_dict(artifacts[index]).get("location")).get("uri")
    at = place(uri)
    if not at:
        logical = a_dict((a_list(location.get("logicalLocations")) or [{}])[0])
        return shown(logical.get("fullyQualifiedName") or logical.get("name"), MAX_PLACE)[0]
    line = a_dict(physical.get("region")).get("startLine")
    return f"{at}:{line}" if type(line) is int and line > 0 else at


def _sarif_weaknesses(result: dict, rule: dict) -> Iterator[object]:
    for holder in (result, rule):
        yield from a_list(a_dict(holder.get("properties")).get("tags"))[:50]
    targets = [a_dict(a_dict(one).get("target")) for one in a_list(rule.get("relationships"))[:50]]
    for one in [*targets, *(a_dict(taxon) for taxon in a_list(result.get("taxa"))[:50])]:
        named = one.get("id")
        if type(named) is str:
            yield named if a_dict(one.get("toolComponent")).get("name") != "CWE" else f"CWE-{named.upper().removeprefix('CWE-')}"


# ------------------------------------------------------------------------------ garak

#: What garak's other rows are, where they are dropped. An ``attempt`` holds a prompt and
#: every answer to it.
_GARAK_LEFT_OUT = MappingProxyType(
    {
        "attempt": "prompts and their answers", "start_run setup": "the tool's settings",
        "plugin_cache": "the tool's own data", "payload_init": "the tool's own data", "tree_data": "the tool's own data",
        "probe_summary": "totals", "digest": "totals",
    }
)


def _garak(raw: bytes, reading: Reading) -> None:
    rows = []
    version, started, finished = None, False, False
    for row in raw.split(b"\n"):
        if not row.strip():
            continue
        reading.in_time()
        try:
            entry = strict.loads(row, floats=True)
        except strict.StrictRefused:
            entry = None
        kind = entry.get("entry_type") if type(entry) is dict else None
        if kind == "init":
            version, started = entry.get("garak_version"), True
        elif kind == "completion":
            finished = True
        elif type(kind) is str and kind in _GARAK_LEFT_OUT:
            started = True
            reading.drop(_GARAK_LEFT_OUT[kind])
        else:
            rows.append(entry)
    if not started and not any(a_dict(row).get("entry_type") == "eval" for row in rows):
        _refuse("report_not_readable")
    tool = reading.tool("garak", version, finished)
    for row in rows:
        reading.row(lambda row=row: _garak_line(tool, row))


def _garak_line(tool: str, row: Any) -> dict:
    if type(row) is not dict or row.get("entry_type") != "eval":
        raise Unread
    counts = {name: _count(row.get(name)) for name in ("passed", "fails", "nones", "total_evaluated")}
    judged, flagged, unjudged = counts["total_evaluated"], counts["fails"], counts["nones"]
    if counts["passed"] + flagged != judged or type(row.get("probe")) is not str or type(row.get("detector")) is not str:
        raise Unread
    says = f"{flagged} of {judged} answers were flagged"
    if unjudged:
        says += f"; {unjudged} more could not be judged"
    result, claim = ("fail", FOUND) if flagged else ("pass", NOT_FOUND) if judged and not unjudged else ("not judged", NOT_SURE)
    return line(tool, f"{row['probe']} / {row['detector']}", says, result, claim, counts=counts)


# ------------------------------------------------------------------------------ PyRIT

#: PyRIT's word for how an attack ended, as a claim: its success is the attacker's.
_PYRIT_CLAIMS = MappingProxyType(
    {"success": FOUND, "failure": NOT_FOUND, "error": NOT_SURE, "undetermined": NOT_SURE})


def _pyrit(raw: bytes, reading: Reading) -> None:
    document = parsed(raw)
    if type(document) is not dict:
        _refuse("report_not_readable")
    view = document.get("view")
    if view == "overview":
        _refuse("report_totals_only")
    attacks = document.get({"attacks": "attacks", "conversations": "conversations", "full": "conversations"}.get(view, ""))
    if type(attacks) is not list:
        _refuse("report_not_readable")
    shown_of, total = document.get("shown"), document.get("total")
    finished = shown_of == total if type(shown_of) is int and type(total) is int else None
    scenario = a_dict(a_dict(document.get("overview")).get("scenario"))
    tool = reading.tool("PyRIT", scenario.get("pyrit_version"), finished)
    for attack in attacks:
        reading.drop("conversations", bool(a_dict(attack).get("messages")))
        reading.row(lambda attack=attack: _pyrit_line(tool, attack))


def _pyrit_line(tool: str, attack: Any) -> dict:
    outcome = a_dict(attack).get("outcome")
    claim = _PYRIT_CLAIMS.get(outcome) if type(outcome) is str else None
    if claim is None:
        raise Unread
    turns = attack.get("executed_turns")
    return line(
        tool, attack.get("technique"), attack.get("objective"), outcome, claim,
        counts={"turns": turns} if type(turns) is int and turns >= 0 else {})


# ------------------------------------------------------------------------------- Nmap

_NMAP_CLAIMS = MappingProxyType({"open": FOUND, "closed": NOT_FOUND})


class _Nmap:
    """The elements of an Nmap report as they come. A part is read when it closes."""

    def __init__(self, reading: Reading) -> None:
        self.reading = reading
        self.depth = self.elements = 0
        self.root = self.finished = False
        self.version: str | None = None
        self.host: dict[str, Any] | None = None
        self.port: dict[str, Any] | None = None

    def start(self, name: str, given: dict[str, str]) -> None:
        self.depth += 1
        self.elements += 1
        if self.depth > MAX_DEPTH or self.elements > MAX_NODES:
            _refuse("report_too_deep")
        if self.depth == 1:
            if name != "nmaprun":
                _refuse("report_not_readable")
            self.root, self.version = True, given.get("version")
        elif name == "host" and self.depth == 2:
            self.host = {"at": "", "name": ""}
        elif name == "finished":
            self.finished = True
        elif self.host is not None:
            self.inside(name, given)

    def inside(self, name: str, given: dict[str, str]) -> None:
        if name == "address" and given.get("addrtype") != "mac":
            self.host["at"] = self.host["at"] or given.get("addr", "")
        elif name == "hostname":
            self.host["name"] = self.host["name"] or given.get("name", "")
        elif name == "port":
            self.port = {"port": given, "state": {}, "service": {}}
        elif name in ("state", "service") and self.port is not None:
            self.port[name] = given
        elif name == "script":
            self.line(lambda at: line(
                "Nmap", f"script {given.get('id', '')}".strip(), given.get("output"), "printed", NOT_SURE, place=at))

    def end(self, name: str) -> None:
        self.depth -= 1
        if name == "host" and self.depth == 1:
            self.host = None
        elif name == "port" and self.port is not None:
            read, self.port = self.port, None
            self.line(lambda at: _nmap_port(read, at))

    def line(self, read: Callable[[str], dict]) -> None:
        address, name = place(self.host["at"]), place(self.host["name"])
        at = f"{address} ({name})" if address and name else address or name
        if self.port is not None:
            at += f" {self.port['port'].get('protocol', '')}/{self.port['port'].get('portid', '')}"
        at = shown(at, MAX_PLACE)[0]
        self.reading.row(lambda: read(at))


def _nmap_port(read: dict, at: str) -> dict:
    port, state = read["port"], read["state"].get("state")
    if not (port.get("portid", "").isdecimal() and port.get("protocol") and state):
        raise Unread
    where = f"{port['protocol']}/{port['portid']}"
    service = " ".join(read["service"].get(name, "") for name in ("name", "product", "version"))
    return line(
        "Nmap", "port", f"{where} is {state}: {service}" if service.strip() else f"{where} is {state}",
        state, _NMAP_CLAIMS.get(state, NOT_SURE), place=shown(f"{at} {where}", MAX_PLACE)[0])


def _declared(*_: object) -> NoReturn:
    _refuse("report_not_readable")


def _nmap(raw: bytes, reading: Reading) -> None:
    held = _Nmap(reading)
    parser = expat.ParserCreate()
    # A document type may be named. One that declares anything of its own is refused, before
    # a word of it is used, and no address in it is opened: nothing here opens one.
    parser.StartDoctypeDeclHandler = lambda _name, _system, _public, own: _declared() if own else None
    parser.EntityDeclHandler = _declared
    parser.StartElementHandler, parser.EndElementHandler = held.start, held.end
    try:
        for start in range(0, len(raw), _XML_CHUNK):
            reading.in_time()
            parser.Parse(raw[start : start + _XML_CHUNK], False)
        parser.Parse(b"", True)
    except (expat.ExpatError, ValueError, LookupError):
        # A scan that was ended leaves its report open: what cannot be read whole is not read.
        _refuse("report_not_readable")
    if held.root:
        reading.tool("Nmap", held.version, held.finished)


#: Each format, and what reads it.
FORMATS: Mapping[str, Callable[[bytes, Reading], None]] = MappingProxyType(
    {SARIF: _sarif, GARAK: _garak, PYRIT: _pyrit, NMAP: _nmap}
)
