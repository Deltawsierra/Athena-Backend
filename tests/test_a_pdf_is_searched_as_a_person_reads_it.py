"""A planted value is searched for in what a PDF shows, whatever made the PDF.

``tests/pdf_text.py`` is what the searches read a PDF through. These hold it to both
exporters' output, WeasyPrint's (glyph numbers in subset fonts) and ReportLab's (plain
text), and to its refusals: a file it cannot read is never one a value is absent from.
"""

from __future__ import annotations

import html
import io
import secrets
import sys
import zlib

import pytest

from tests import pdf_text
from tests.canary_search import Needles, search
from tests.pdf_text import PRODUCERS, PdfUnreadable, exporters, pdf_texts, read_pdf, uppercased, use_exporter

HOST = "offline.invalid"
PRINTABLE = "".join(chr(code) for code in range(33, 127))


def _weasyprint(*paragraphs: str, style: str = "", title: str = "") -> bytes:
    from weasyprint import HTML

    body = "".join(f"<p>{html.escape(text)}</p>" for text in paragraphs)
    return HTML(string=f"<title>{html.escape(title)}</title><style>{style}</style>{body}").write_pdf()


def _reportlab(*paragraphs: str, style: str = "", title: str = "") -> bytes:
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import Paragraph, SimpleDocTemplate

    look = ParagraphStyle("text", splitLongWords=1, textTransform="uppercase" if "uppercase" in style else None)
    buffer = io.BytesIO()
    SimpleDocTemplate(buffer, title=title).build([Paragraph(html.escape(text), look) for text in paragraphs])
    return buffer.getvalue()


@pytest.fixture(params=exporters())
def make(request):
    return {"weasyprint": _weasyprint, "reportlab": _reportlab}[request.param]


def _found(texts, canary: str) -> set[str]:
    needles = Needles({"planted": canary}, uppercased({"planted": canary}))
    return {form for _origin, form, _digest, _context in search(texts, needles)}


# --------------------------------------------------------------- both exporters


def test_a_value_on_the_page_is_found(make):
    canary = "cnry" + secrets.token_hex(12)
    texts = pdf_texts(make(f"target {HOST}", f"key {canary}"), marker=HOST)
    assert "raw" in _found(texts, canary)


def test_a_value_wrapped_over_lines_is_found_whole(make):
    canary = "cnry" + secrets.token_hex(150)
    data = make(HOST, canary, style="p { width: 90mm; overflow-wrap: anywhere }")
    assert canary not in read_pdf(data).lines, "the value was not wrapped, so this shows nothing"
    assert "raw" in _found(pdf_texts(data, marker=HOST), canary)


def test_a_value_set_in_capitals_is_found(make):
    canary = "cnry" + secrets.token_hex(12)
    texts = pdf_texts(make(HOST.upper(), canary, style="p { text-transform: uppercase }"), marker=HOST.upper())
    assert "upper" in _found(texts, canary) and "raw" not in _found(texts, canary)


def test_a_value_in_the_title_is_found(make):
    canary = "cnry" + secrets.token_hex(12)
    assert "raw" in _found(pdf_texts(make(HOST, title=f"report {canary}"), marker=HOST), canary)


def test_every_printable_character_reads_back_as_itself(make):
    assert PRINTABLE in read_pdf(make(HOST, PRINTABLE)).joined
    assert PRINTABLE in read_pdf(make(HOST, PRINTABLE, style="p { letter-spacing: 2pt }")).joined


def test_words_that_are_not_on_the_page_fail_the_read(make):
    with pytest.raises(PdfUnreadable, match="marker_missing"):
        pdf_texts(make(HOST), marker="another.invalid")
    with pytest.raises(PdfUnreadable, match="marker_missing"):
        pdf_texts(make(HOST), marker="")


@pytest.mark.parametrize("exporter", exporters())
def test_a_value_leaked_into_the_scan_report_is_found_whichever_exporter_made_it(exporter, monkeypatch, db):
    from django.contrib.auth import get_user_model

    from pentest.models import PentestScan
    from pentest.utils import render_scan_pdf_bytes

    use_exporter(exporter, monkeypatch)
    canary = "cnry" + secrets.token_hex(12)
    scan = PentestScan.objects.create(
        user=get_user_model().objects.create_user(username="reader", password=None),
        target_url=f"https://{HOST}/", consent=True, status=PentestScan.STATUS_COMPLETED,
        engine_response={"results": [{"type": "finding", "title": f"leaked {canary}", "severity": "high",
                                      "evidence": f"key {canary}"}]},
    )
    data = render_scan_pdf_bytes(scan)
    assert PRODUCERS[exporter] in read_pdf(data).producer
    assert "raw" in _found(pdf_texts(data, marker=HOST), canary)


def test_where_weasyprint_cannot_be_imported_the_skip_names_it(monkeypatch):
    monkeypatch.setitem(sys.modules, "weasyprint", None)
    production, fallback = exporters()
    (skip,) = production.marks
    assert production.values == ("weasyprint",) and fallback == "reportlab"
    assert skip.args == (True,)
    assert "the production PDF exporter was not exercised" in skip.kwargs["reason"]


# ------------------------------------------------- a file written by hand, and refusals

_MAP = b"""1 begincodespacerange <0000> <ffff> endcodespacerange
2 beginbfchar <0001> <0063> <0002> <006600660069> endbfchar
2 beginbfrange <0010> <0012> <0061> <0020> <0021> [<0078> <0079>] endbfrange"""
_GLYPHS = "/Type /Font /Subtype /Type0 /BaseFont /Made /Encoding /Identity-H"


def _stream(data: bytes, entries: str = "") -> bytes:
    return f"<< /Length {len(data)} {entries} >>\nstream\n".encode() + data + b"\nendstream"


def _pdf(content: bytes, *more: bytes, font: str = _GLYPHS + " /ToUnicode 5 0 R", to_unicode: bytes = _MAP,
         entries: str = "", trailer: str = "") -> bytes:
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 /Resources << /Font << /F1 4 0 R >> >> >>",
        b"<< /Type /Page /Parent 2 0 R /Contents 6 0 R >>",
        f"<< {font} >>".encode(),
        _stream(to_unicode),
        _stream(content, entries),
        *more,
    ]
    body = b"".join(b"%d 0 obj\n%b\nendobj\n" % (number, one) for number, one in enumerate(objects, start=1))
    return b"%PDF-1.7\n" + body + f"trailer\n<< /Root 1 0 R {trailer} >>\n%%EOF\n".encode()


def test_a_font_map_is_read_character_by_character_range_and_list():
    content = b"BT /F1 9 Tf [<0001> -20 <0002>] TJ <001000110012> Tj <00200021> ' ET"
    assert read_pdf(_pdf(content)).shown == (("cffi", "abc", "xy"),)


def test_a_font_chosen_inside_a_saved_state_ends_with_it():
    other = b"<< /Type /Font /Subtype /Type1 /BaseFont /Plain /Encoding /WinAnsiEncoding >>"
    page = b"<< /Type /Page /Contents 9 0 R /Resources << /Font << /F1 4 0 R /F2 7 0 R >> >> >>"
    content = _stream(b"BT /F1 9 Tf q /F2 9 Tf (a \\(b\\) \\143\\\nd) Tj Q <0010> Tj ET")
    assert read_pdf(_pdf(b"", other, page, content)).shown == ((), ("a (b) cd", "a"))


def test_the_text_of_a_form_and_of_a_pattern_is_read():
    fonts = "/Resources << /Font << /F1 4 0 R >> >>"
    form = _stream(b"BT /F1 9 Tf <0010> Tj ET", f"/Type /XObject /Subtype /Form {fonts}")
    pattern = _stream(b"BT /F1 9 Tf <0011> Tj ET", f"/PatternType 1 {fonts}")
    assert read_pdf(_pdf(b"", form, pattern)).shown == ((), ("a",), ("b",))


def test_an_object_kept_in_an_object_stream_is_read():
    held = b"8 0 9 27 " + b"<< /Title (kept inside) >> " + b"[(second)]"
    data = zlib.compress(held)
    assert read_pdf(_pdf(b"", _stream(data, "/Type /ObjStm /N 2 /First 9 /Filter /FlateDecode"))).strings == (
        "kept inside", "second",
    )


_SHOW = b"BT /F1 9 Tf <0001> Tj ET"


@pytest.mark.parametrize(
    ("code", "data"),
    [
        ("not_a_pdf", b"<html>"),
        ("font_without_a_text_map", _pdf(_SHOW, font=_GLYPHS)),
        ("font_without_a_text_map", _pdf(_SHOW, font="/Type /Font /Subtype /Type1 /BaseFont /Symbol")),
        ("font_without_a_text_map", _pdf(b"BT /F9 9 Tf <0001> Tj ET")),
        ("font_without_a_text_map", _pdf(b"BT <0001> Tj ET")),
        ("glyph_without_text", _pdf(b"BT /F1 9 Tf <00010099> Tj ET")),
        ("glyph_without_text", _pdf(_SHOW, to_unicode=b"1 beginbfchar <0001> <> endbfchar")),
        ("unsupported_filter", _pdf(_SHOW, entries="/Filter /LZWDecode")),
        ("encrypted", _pdf(_SHOW, trailer="/Encrypt 9 0 R")),
        ("object_twice", _pdf(_SHOW) + b"3 0 obj << /Type /Page >> endobj"),
        ("damaged", _pdf(_SHOW, entries="/Filter /FlateDecode")),
        ("damaged", _pdf(b"BT /F1 9 Tf <00> Tj ET")),
        ("damaged", _pdf(b"BT /F1 9 Tf (never closed Tj ET")),
        ("damaged", _pdf(_SHOW, entries="/Filter /FlateDecode").partition(b"endstream")[0]),
    ],
)
def test_a_file_that_cannot_be_read_is_refused_by_name(code, data):
    with pytest.raises(PdfUnreadable) as refused:
        pdf_texts(data, marker="c")
    assert refused.value.code == code


@pytest.mark.parametrize(
    ("limit", "most"),
    [("MAX_FILE_BYTES", 50), ("MAX_STREAM_BYTES", 50), ("MAX_INFLATED_BYTES", 50), ("MAX_OBJECTS", 3),
     ("MAX_TOKENS", 30), ("MAX_MAP_ENTRIES", 3)],
)
def test_a_file_past_a_limit_is_refused_by_name(monkeypatch, limit, most):
    packed = zlib.compress(b" " * 5000 + _SHOW)
    data = _pdf(packed, entries="/Filter /FlateDecode")
    assert read_pdf(data).shown == (("c",),)
    read_pdf.cache_clear()
    monkeypatch.setattr(pdf_text, limit, most)
    with pytest.raises(PdfUnreadable) as refused:
        read_pdf(data)
    assert refused.value.code == "too_large"


# ------------------------------------------------- the search claims nothing of an unread PDF


def test_an_unread_pdf_fails_every_absence_claimed_of_its_sink():
    from tests import test_no_planted_secret_leaves_through_a_sink as harness

    unread = harness.PdfRead("exports", "get /report", "", "the PDF's text could not be read (damaged)")
    observed = harness.Observation([], [], set(), [], "reportlab", [unread])
    for origin in harness.CREDENTIALS:
        with pytest.raises(AssertionError, match="could not be read"):
            harness.test_a_declared_sink_never_carries_the_canary(observed, origin, "exports")
        harness.test_a_declared_sink_never_carries_the_canary(observed, origin, "logs")


def test_a_pdf_the_harness_cannot_read_is_noted_and_kept(tmp_path):
    from tests import test_no_planted_secret_leaves_through_a_sink as harness

    world = harness.World(tmp_path)
    docs = {"exports": []}
    world.read_pdf(docs, "exports", "get /a", _pdf(_SHOW), "c")
    world.read_pdf(docs, "exports", "get /b", _pdf(_SHOW, font=_GLYPHS), "c")
    world.read_pdf(docs, "exports", "get /c", _pdf(_SHOW), "")
    assert [bool(pdf.why) for pdf in world.pdfs] == [False, True, True]
    assert [label for label, _texts in docs["exports"]] == ["get /a", "get /b", "get /c"]
