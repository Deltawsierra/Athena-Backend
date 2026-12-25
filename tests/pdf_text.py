"""The text of a PDF as a person reads it, whatever made the file.

The searches for a planted value looked in a PDF's inflated streams for plain text.
ReportLab writes a report's text that way. WeasyPrint writes glyph numbers in subset
fonts, and only each font's own ToUnicode map says which characters they are: there
the search found nothing because it had read nothing.

``read_pdf`` reads either. It takes the file apart (its objects, object streams and
filters), follows every page, form and tiling pattern, and decodes each string shown
through the font in force: its ToUnicode map, or the named encoding of a font that has
none. Nothing is guessed: a font with no map, a glyph the map leaves out or maps to
nothing, a filter or an encryption it does not know, and a file past its limits are
each refused by name (``PdfUnreadable.code``), never read as text that is not there.

``pdf_texts`` is what a search calls. It takes words the caller knows are on the page
and raises unless they are in the text it decoded, so an absence is only ever claimed
of a file that was read.

What it does not read: the pixels of an image, and text drawn as outlines. A map that
is wrong (one glyph shared by two characters is named once) is believed, as a PDF
viewer's own search and copy believe it.

The production requirements install WeasyPrint and the development ones do not, so
``exporters`` gives a fixture both, and names the one that could not be run.
"""

from __future__ import annotations

import base64
import binascii
import functools
import re
import sys
import zlib
from collections.abc import Iterator
from dataclasses import dataclass

import pytest

MAX_FILE_BYTES = 64 * 1024 * 1024
#: Of one stream, and of every stream of a file together.
MAX_STREAM_BYTES = 64 * 1024 * 1024
MAX_INFLATED_BYTES = 256 * 1024 * 1024
MAX_OBJECTS = 200_000
MAX_TOKENS = 20_000_000
MAX_MAP_ENTRIES = 200_000
MAX_PAGE_TREE_DEPTH = 64


class PdfUnreadable(AssertionError):
    """The PDF's text could not be read, so nothing can be said to be absent from it."""

    def __init__(self, code: str, why: str):
        self.code = code
        super().__init__(f"the PDF's text could not be read ({code}): {why}")


class Name(str):
    """A PDF name, without its slash."""

    __slots__ = ()


class Word(str):
    """A PDF keyword or a content operator."""

    __slots__ = ()


@dataclass(frozen=True)
class Ref:
    number: int


@dataclass
class Stream:
    entries: dict
    raw: bytes


@dataclass(frozen=True)
class PdfText:
    #: What each page, form and pattern shows: one text per string shown, in order.
    shown: tuple[tuple[str, ...], ...]
    #: Every string outside the pages: the title, the producer, a link's address.
    strings: tuple[str, ...]
    #: Every stream that is not an image, decoded.
    streams: tuple[bytes, ...]
    producer: str

    @property
    def lines(self) -> str:
        return "\n".join("\n".join(part) for part in self.shown)

    @property
    def joined(self) -> str:
        """The same with nothing between: a value wrapped over two lines is whole here."""
        return "".join("".join(part) for part in self.shown)


# ---------------------------------------------------------------------------
# Tokens and values
# ---------------------------------------------------------------------------

_SPACE = rb"\x00\t\n\x0c\r "
_REGULAR = rb"[^" + _SPACE + rb"()<>\[\]{}/%]"
_TOKEN = re.compile(
    rb"(?:[" + _SPACE + rb"]+|%[^\r\n]*)*"
    rb"(?:(?P<hex><(?!<)[^>]*>)|(?P<mark><<|>>|[\[\]{}])|(?P<string>\()"
    rb"|(?P<name>/" + _REGULAR + rb"*)|(?P<word>" + _REGULAR + rb"+))"
)
_NUMBER = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)")
_NAME_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_IN_STRING = re.compile(rb"[()\\]")
_ESCAPES = {
    b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f", b"(": b"(", b")": b")", b"\\": b"\\",
}
_OCTAL = re.compile(rb"[0-7]{1,3}")
_OPENS = {">>": "<<", "]": "["}


def _literal(data: bytes, at: int) -> tuple[bytes, int]:
    """The literal string whose opening bracket ends at ``at``, and where it ends."""
    out, depth, start = bytearray(), 1, at
    while found := _IN_STRING.search(data, at):
        mark, at = found.group(), found.end()
        if mark == b"(":
            depth += 1
        elif mark == b")":
            depth -= 1
            if depth == 0:
                out += data[start : found.start()]
                return bytes(out), at
        else:
            out += data[start : found.start()]
            octal = _OCTAL.match(data, at)
            following = data[at : at + 1]
            if octal:
                out.append(int(octal.group(), 8) & 0xFF)
                at = octal.end()
            elif following in (b"\r", b"\n"):  # a line carried on
                at += 2 if data[at : at + 2] == b"\r\n" else 1
            else:
                out += _ESCAPES.get(following, following)
                at += 1
            start = at
    raise PdfUnreadable("damaged", "a string never ends")


class _Reader:
    """One file's tokens, counted."""

    def __init__(self) -> None:
        self.tokens = 0
        self.inflated = 0

    def token(self, data: bytes, at: int):
        """The next token and where it ends; ``None`` at the end of ``data``."""
        found = _TOKEN.match(data, at)
        if found is None:
            if data[at:].strip(b"\x00\t\n\x0c\r ") and not data[at:].lstrip(b"\x00\t\n\x0c\r ").startswith(b"%"):
                raise PdfUnreadable("damaged", "bytes that are no PDF token")
            return None, len(data)
        self.tokens += 1
        if self.tokens > MAX_TOKENS:
            raise PdfUnreadable("too_large", f"more than {MAX_TOKENS} tokens")
        kind, text, end = found.lastgroup, found.group(found.lastgroup), found.end()
        if kind == "string":
            return _literal(data, end)
        if kind == "hex":
            digits = b"".join(text[1:-1].replace(b"\x00", b" ").split())
            return bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii")), end
        if kind == "name":
            return Name(_NAME_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), text[1:]).decode("latin-1")), end
        if kind == "word" and _NUMBER.fullmatch(text):
            return (float(text) if b"." in text else int(text)), end
        return Word(text.decode("latin-1")), end

    def step(self, stack: list, value) -> bool:
        """``value`` put on ``stack``, an array or a dictionary closed by it built
        there. False for a keyword or an operator, which is the caller's."""
        if not isinstance(value, Word) or value in ("<<", "["):
            stack.append(value)
        elif value in _OPENS:
            items = []
            while stack and not (isinstance(stack[-1], Word) and stack[-1] == _OPENS[value]):
                items.append(stack.pop())
            if not stack:
                raise PdfUnreadable("damaged", f"{value} closes nothing")
            stack.pop()
            items.reverse()
            if value == ">>":
                if len(items) % 2 or not all(isinstance(key, Name) for key in items[::2]):
                    raise PdfUnreadable("damaged", "a dictionary whose keys are not names")
                items = dict(zip(items[::2], items[1::2], strict=True))
            stack.append(items)
        elif value == "R" and len(stack) >= 2 and isinstance(stack[-1], int) and isinstance(stack[-2], int):
            stack.pop()
            stack.append(Ref(stack.pop()))
        elif value in ("true", "false", "null"):
            stack.append({"true": True, "false": False, "null": None}[value])
        else:
            return False
        return True

    def value(self, data: bytes, at: int):
        """The one value at ``at``, the keyword after it, and where that ends."""
        stack: list = []
        while True:
            token, at = self.token(data, at)
            if token is None or not self.step(stack, token):
                break
        if len(stack) != 1:
            raise PdfUnreadable("damaged", f"an object holding {len(stack)} values")
        return stack[0], token, at

    # -- filters ---------------------------------------------------------------

    def _inflate(self, data: bytes) -> bytes:
        inflater = zlib.decompressobj()
        out = inflater.decompress(data, MAX_STREAM_BYTES)
        if not inflater.eof:
            if len(out) >= MAX_STREAM_BYTES:
                raise PdfUnreadable("too_large", f"a stream of more than {MAX_STREAM_BYTES} bytes")
            raise PdfUnreadable("damaged", "a compressed stream that ends early")
        return out

    def decode(self, stream: Stream, resolve) -> bytes:
        filters = resolve(stream.entries.get("Filter")) or []
        params = resolve(stream.entries.get("DecodeParms")) or []
        data = stream.raw
        for one in filters if isinstance(filters, list) else [filters]:
            one = resolve(one)
            if one in ("FlateDecode", "Fl"):
                data = self._inflate(data)
            elif one in ("ASCII85Decode", "A85"):
                text = data.strip()
                data = base64.a85decode(text if text.startswith(b"<~") else b"<~" + text, adobe=True)
            elif one in ("ASCIIHexDecode", "AHx"):
                data = bytes.fromhex(data.partition(b">")[0].decode("ascii"))
            else:
                raise PdfUnreadable("unsupported_filter", f"a stream written with {one}")
        for one in params if isinstance(params, list) else [params]:
            if (resolve(one) or {}).get("Predictor", 1) != 1:
                raise PdfUnreadable("unsupported_filter", "a stream written with a predictor")
        self.inflated += len(data)
        if self.inflated > MAX_INFLATED_BYTES:
            raise PdfUnreadable("too_large", f"more than {MAX_INFLATED_BYTES} bytes in its streams")
        return data


# ---------------------------------------------------------------------------
# The file's objects
# ---------------------------------------------------------------------------

_OBJECT = re.compile(rb"(?<!\d)(\d{1,10})[" + _SPACE + rb"]+\d{1,5}[" + _SPACE + rb"]+obj(?![A-Za-z])")
_END_STREAM = re.compile(rb"[" + _SPACE + rb"]*endstream")


class _File:
    def __init__(self, data: bytes):
        if not data.startswith(b"%PDF-"):
            raise PdfUnreadable("not_a_pdf", "it does not begin as one")
        if len(data) > MAX_FILE_BYTES:
            raise PdfUnreadable("too_large", f"{len(data)} bytes, more than {MAX_FILE_BYTES}")
        self.reader = _Reader()
        self.objects: dict[int, object] = {}
        self.decoded: dict[int, bytes] = {}
        between, at = [], 0
        while found := _OBJECT.search(data, at):
            between.append(data[at : found.start()])
            value, keyword, at = self.reader.value(data, found.end())
            if keyword == "stream":
                value, at = self._stream(value, data, at)
            elif keyword != "endobj":
                raise PdfUnreadable("damaged", f"object {int(found.group(1))} does not end")
            self._keep(int(found.group(1)), value)
        between.append(data[at:])
        if any(b"/Encrypt" in part for part in between) or any(
            isinstance(one, Stream) and one.entries.get("Type") == "XRef" and "Encrypt" in one.entries
            for one in self.objects.values()
        ):
            raise PdfUnreadable("encrypted", "its strings and streams are encrypted")
        for one in [one for one in self.objects.values() if isinstance(one, Stream)]:
            if one.entries.get("Type") == "ObjStm":
                self._unpack(one)

    def _keep(self, number: int, value) -> None:
        if number in self.objects:
            raise PdfUnreadable("object_twice", f"object {number} is written twice, and only one of them is shown")
        if len(self.objects) >= MAX_OBJECTS:
            raise PdfUnreadable("too_large", f"more than {MAX_OBJECTS} objects")
        self.objects[number] = value

    def _stream(self, entries, data: bytes, at: int) -> tuple[Stream, int]:
        if not isinstance(entries, dict):
            raise PdfUnreadable("damaged", "a stream with no dictionary")
        at += 2 if data[at : at + 2] == b"\r\n" else 1
        length = self.get(entries.get("Length"))
        end = _END_STREAM.match(data, at + length) if isinstance(length, int) and length >= 0 else None
        if end is not None:
            return Stream(entries, data[at : at + length]), end.end()
        # A length written after the stream, or a wrong one: the stream ends at its word.
        stop = data.find(b"endstream", at)
        if stop < 0:
            raise PdfUnreadable("damaged", "a stream never ends")
        return Stream(entries, data[at:stop]), stop + len(b"endstream")

    def _unpack(self, stream: Stream) -> None:
        data = self.bytes_of(stream)
        count, first = self.get(stream.entries.get("N")), self.get(stream.entries.get("First"))
        header = [int(word) for word in data[:first].split()]
        if len(header) != 2 * count:
            raise PdfUnreadable("damaged", "an object stream whose index is not its length")
        for number, offset in zip(header[::2], header[1::2], strict=True):
            stack: list = []
            at = first + offset
            while not stack or any(isinstance(one, Word) for one in stack):
                token, at = self.reader.token(data, at)
                if token is None or not self.reader.step(stack, token):
                    raise PdfUnreadable("damaged", f"object {number} does not end")
            self._keep(number, stack[0])

    def get(self, value):
        """``value``, or the object it refers to (``None`` where there is none)."""
        for _ in range(MAX_PAGE_TREE_DEPTH):
            if not isinstance(value, Ref):
                return value
            value = self.objects.get(value.number)
        raise PdfUnreadable("damaged", "a reference that refers to itself")

    def table(self, value) -> dict:
        value = self.get(value)
        if isinstance(value, Stream):
            return value.entries
        return value if isinstance(value, dict) else {}

    def bytes_of(self, stream: Stream) -> bytes:
        key = id(stream)
        if key not in self.decoded:
            self.decoded[key] = self.reader.decode(stream, self.get)
        return self.decoded[key]


# ---------------------------------------------------------------------------
# Fonts
# ---------------------------------------------------------------------------

_NAMED_ENCODINGS = {"WinAnsiEncoding": "cp1252", "MacRomanEncoding": "mac_roman"}


@dataclass(frozen=True)
class _Font:
    name: str
    #: Bytes to one glyph number.
    width: int
    text: dict[int, str]

    def read(self, string: bytes) -> str:
        if len(string) % self.width:
            raise PdfUnreadable("damaged", f"a string of {self.name} that ends inside a glyph number")
        out = []
        for at in range(0, len(string), self.width):
            glyph = int.from_bytes(string[at : at + self.width], "big")
            character = self.text.get(glyph)
            if not character:
                raise PdfUnreadable("glyph_without_text", f"{self.name} shows glyph {glyph} and does not say what it is")
            out.append(character)
        return "".join(out)


def _to_unicode(reader: _Reader, data: bytes, name: str) -> dict[int, str]:
    """A ToUnicode map: its bfchar and bfrange sections."""
    text: dict[int, str] = {}
    stack: list = []
    at = 0

    def put(glyph: int, characters: bytes) -> None:
        if len(text) >= MAX_MAP_ENTRIES:
            raise PdfUnreadable("too_large", f"{name} maps more than {MAX_MAP_ENTRIES} glyphs")
        text[glyph] = characters.decode("utf-16-be")

    while True:
        token, at = reader.token(data, at)
        if token is None:
            return text
        if reader.step(stack, token):
            continue
        if token == "usecmap":
            raise PdfUnreadable("font_without_a_text_map", f"{name}'s map is built on another")
        if token == "endbfchar":
            for glyph, characters in zip(stack[::2], stack[1::2], strict=True):
                put(int.from_bytes(glyph, "big"), characters)
        elif token == "endbfrange":
            for low, high, to in zip(stack[::3], stack[1::3], stack[2::3], strict=True):
                low, high = int.from_bytes(low, "big"), int.from_bytes(high, "big")
                if high - low >= MAX_MAP_ENTRIES:
                    raise PdfUnreadable("too_large", f"{name} maps more than {MAX_MAP_ENTRIES} glyphs")
                for step in range(high - low + 1):
                    if isinstance(to, list):
                        put(low + step, to[step])
                    else:
                        last = int.from_bytes(to[-2:], "big") + step
                        put(low + step, to[:-2] + last.to_bytes(2, "big"))
        stack.clear()


def _font(file: _File, entries: dict) -> _Font:
    name = f"font {entries.get('BaseFont', 'unnamed')}"
    composite = entries.get("Subtype") == "Type0"
    encoding = file.get(entries.get("Encoding"))
    if composite and encoding not in ("Identity-H", "Identity-V"):
        raise PdfUnreadable("font_without_a_text_map", f"{name} numbers its glyphs in a way this does not read")
    to_unicode = file.get(entries.get("ToUnicode"))
    if isinstance(to_unicode, Stream):
        text = _to_unicode(file.reader, file.bytes_of(to_unicode), name)
    elif not composite and isinstance(encoding, Name) and encoding in _NAMED_ENCODINGS:
        codec = _NAMED_ENCODINGS[encoding]
        # A code the encoding leaves undefined is drawn as a bullet (ISO 32000-1, D.2).
        text = {code: bytes([code]).decode(codec, "ignore") or "\u2022" for code in range(256)}
    else:
        raise PdfUnreadable("font_without_a_text_map", f"{name} does not say what its glyphs are")
    return _Font(name, 2 if composite else 1, text)


# ---------------------------------------------------------------------------
# What a page shows
# ---------------------------------------------------------------------------

_INLINE_IMAGE_END = re.compile(rb"[" + _SPACE + rb"]EI(?=[" + _SPACE + rb"]|\Z)")


def _shows(file: _File, data: bytes, resources: dict) -> Iterator[str]:
    """Each string the content ``data`` shows, decoded through the font in force."""
    named = file.table(resources.get("Font"))
    states = file.table(resources.get("ExtGState"))
    fonts: dict[str, _Font] = {}
    font: _Font | None = None
    saved: list[_Font | None] = []
    stack: list = []
    at = 0
    while True:
        token, at = file.reader.token(data, at)
        if token is None:
            return
        if file.reader.step(stack, token):
            continue
        if token == "Tf":
            name = stack[-2]
            if name not in fonts:
                entries = file.table(named.get(name))
                if not entries:
                    raise PdfUnreadable("font_without_a_text_map", f"the page names a font {name} it does not have")
                fonts[name] = _font(file, entries)
            font = fonts[name]
        elif token == "q":
            saved.append(font)
        elif token == "Q":
            font = saved.pop() if saved else font
        elif token == "gs" and "Font" in file.table(states.get(stack[-1])):
            raise PdfUnreadable("font_without_a_text_map", "a font set by a graphics state")
        elif token in ("Tj", "TJ", "'", '"'):
            pieces = stack[-1] if token == "TJ" else [stack[-1]]
            strings = [piece for piece in pieces if isinstance(piece, bytes)]
            if any(strings):
                if font is None:
                    raise PdfUnreadable("font_without_a_text_map", "text shown before a font is chosen")
                yield font.read(b"".join(strings))
        elif token == "ID":
            end = _INLINE_IMAGE_END.search(data, at)
            if end is None:
                raise PdfUnreadable("damaged", "an inline image never ends")
            at = end.end()
        stack.clear()


def _page_resources(file: _File, page: dict) -> dict:
    for _ in range(MAX_PAGE_TREE_DEPTH):
        if "Resources" in page:
            return file.table(page["Resources"])
        page = file.table(page.get("Parent"))
        if not page:
            return {}
    raise PdfUnreadable("damaged", "a page tree with no top")


def _contents(file: _File) -> Iterator[tuple[bytes, dict]]:
    """Every content stream with its resources: each page's, each form's, each
    tiling pattern's. A form is read once, wherever and however often it is drawn."""
    for one in list(file.objects.values()):
        if isinstance(one, dict) and one.get("Type") == "Page":
            parts = file.get(one.get("Contents")) or []
            streams = [file.get(part) for part in (parts if isinstance(parts, list) else [parts])]
            if not all(isinstance(part, Stream) for part in streams):
                raise PdfUnreadable("damaged", "a page whose content is missing")
            yield b"\n".join(file.bytes_of(part) for part in streams), _page_resources(file, one)
        elif isinstance(one, Stream) and (one.entries.get("Subtype") == "Form" or one.entries.get("PatternType") == 1):
            yield file.bytes_of(one), file.table(one.entries.get("Resources"))


def _text_string(value: bytes) -> str:
    """A string outside a page's content (ISO 32000-1, 7.9.2.2)."""
    if value.startswith(b"\xfe\xff"):
        return value[2:].decode("utf-16-be", "replace")
    if value.startswith(b"\xef\xbb\xbf"):
        return value[3:].decode("utf-8", "replace")
    return value.decode("latin-1")


def _strings(value) -> Iterator[str]:
    waiting = [value]
    while waiting:
        one = waiting.pop()
        if isinstance(one, bytes):
            yield _text_string(one)
        elif isinstance(one, Stream):
            waiting.append(one.entries)
        elif isinstance(one, dict):
            waiting.extend(one.values())
        elif isinstance(one, list):
            waiting.extend(one)


@functools.lru_cache(maxsize=64)
def read_pdf(data: bytes) -> PdfText:
    """The PDF read whole, or ``PdfUnreadable`` naming why it could not be."""
    try:
        file = _File(data)
        shown = tuple(tuple(_shows(file, content, resources)) for content, resources in _contents(file))
        streams = tuple(
            file.bytes_of(one)
            for one in file.objects.values()
            if isinstance(one, Stream) and one.entries.get("Subtype") != "Image" and one.entries.get("Type") != "XRef"
        )
        strings = tuple(text for one in file.objects.values() for text in _strings(one))
        producers = [
            _text_string(one["Producer"])
            for one in file.objects.values()
            if isinstance(one, dict) and isinstance(one.get("Producer"), bytes)
        ]
    except (ValueError, TypeError, LookupError, AttributeError, zlib.error, binascii.Error) as why:
        raise PdfUnreadable("damaged", f"{type(why).__name__} while reading it") from why
    return PdfText(shown, strings, streams, " ".join(producers))


def pdf_texts(data: bytes, *, marker: str) -> list[str]:
    """Everything of the PDF a search looks through, once ``marker`` -- words the caller
    knows a page shows -- is found in the decoded text; ``PdfUnreadable`` otherwise."""
    pdf = read_pdf(data)
    if not marker or not (marker in pdf.lines or marker in pdf.joined):
        raise PdfUnreadable("marker_missing", f"{marker!r} is on the page and is not in the text decoded from it")
    return [
        data.decode("latin-1"), pdf.lines, pdf.joined, "\n".join(pdf.strings),
        *(stream.decode("latin-1") for stream in pdf.streams),
    ]


def uppercased(canaries: dict[str, str]) -> dict[str, dict[str, str]]:
    """Each canary as a style that sets its text in capitals shows it, whole and cut
    short: the glyphs a PDF then holds are the capitals'."""
    return {
        origin: {"upper": value.upper(), "upper-prefix": value.upper()[:16], "upper-suffix": value.upper()[-16:]}
        for origin, value in canaries.items()
    }


# ---------------------------------------------------------------------------
# The two exporters
# ---------------------------------------------------------------------------


def _why_no_weasyprint() -> str:
    try:
        import weasyprint  # noqa: F401 - whether it can be imported is the question
    except Exception as why:  # noqa: BLE001 - a missing wheel and a missing native library both mean it cannot run
        return type(why).__name__
    return ""


def exporters() -> list:
    """A fixture's params: each exporter that makes the scan report."""
    why = _why_no_weasyprint()
    return [
        pytest.param(
            "weasyprint",
            marks=pytest.mark.skipif(
                bool(why),
                reason=f"the production PDF exporter was not exercised: WeasyPrint cannot be imported here ({why})",
            ),
        ),
        "reportlab",
    ]


def use_exporter(exporter: str, patch: pytest.MonkeyPatch) -> None:
    """The scan report made by ``exporter`` until ``patch`` is undone. For ReportLab,
    WeasyPrint's import is blocked, as where only the development requirements are."""
    from audit import views as audit_views

    if exporter == "weasyprint":
        return
    patch.setitem(sys.modules, "weasyprint", None)
    # Imported already, it holds WeasyPrint: it is imported again, and cannot be.
    patch.delitem(sys.modules, "pentest.report_mythos", raising=False)
    patch.setattr(audit_views, "HTML", None)
    patch.setattr(audit_views, "WEASYPRINT_AVAILABLE", False)


#: The word each exporter signs its files' Producer with.
PRODUCERS = {"weasyprint": "WeasyPrint", "reportlab": "ReportLab"}
