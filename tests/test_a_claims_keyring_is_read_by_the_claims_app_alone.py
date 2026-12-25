"""The claims-file app reads its published keys with a reader of its own
(``claimsfile.keyring``), and imports nothing of the economics package.

The accepted form and the refusals are those of the reader the economics receipts are
checked with; the comparison is made here, since a test may import both.
"""

from __future__ import annotations

import ast
import base64
from pathlib import Path

import pytest

from assurance.economics.receipt_service import _published_keys as economics_reader
from claimsfile import keyring
from tests import claims_files

REPO = Path(__file__).resolve().parent.parent


def _text(fill: int) -> str:
    """Thirty-two equal bytes in base64: the form of a public key, and no key of anyone's."""
    return base64.b64encode(bytes([fill]) * 32).decode()


def _entry(fill=1, status="active", **fields) -> dict:
    return {"public_key": _text(fill), "status": status, **fields}


#: The commands that are the economics package's own (tests/test_economics_engine.py).
ECONOMICS = ("economics", "raise_source_trust", "fetch_financial_source", "check_financial_assurance",
             "bind_economics_rows")


def test_the_claims_app_imports_nothing_of_the_economics_package_or_its_commands():
    named = []
    for path in sorted((REPO / "claimsfile").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [getattr(node, "module", None) or "", *(alias.name for alias in node.names)]
                named += [(path.name, name) for name in names if any(word in name for word in ECONOMICS)]
    assert named == []


@pytest.mark.parametrize(
    "document",
    [
        {"keys": {}},
        {"keys": {"b": _entry(2), "a": _entry(1, "retired"), "c": _entry(3, "revoked")}},
        # A revoked key's text is never read.
        {"keys": {"a": {"status": "revoked"}, "b": {"status": "revoked", "public_key": 7}}},
        {"keys": {"a": _entry(1, note="more than is read")}, "also": "more than is read"},
        # Whether the bytes are a key is the core's to say, in both.
        {"keys": {"a": {"public_key": "AAAA", "status": "active"}}},
    ],
)
def test_a_document_both_readers_accept_gives_the_same_keys(document):
    assert keyring._published_keys(document) == economics_reader(document)


@pytest.mark.parametrize(
    ("document", "names"),
    [
        (None, "keys object"),
        (["keys"], "keys object"),
        ({}, "keys object"),
        ({"keys": ["a"]}, "keys object"),
        ({"keys": {"key-one": "text"}}, "'key-one'"),
        ({"keys": {"key-one": {"public_key": _text(1)}}}, "'key-one'"),
        ({"keys": {"key-one": _entry(status="trusted")}}, "'key-one'"),
        ({"keys": {"key-zero": _entry(), "key-one": {"status": "active"}}}, "'key-one'"),
        ({"keys": {"key-one": {"status": "retired", "public_key": 7}}}, "'key-one'"),
        ({"keys": {"key-one": {"status": "active", "public_key": "not-base64!"}}}, "'key-one'"),
        ({"keys": {"key-one": {"status": "active", "public_key": "\u00e9\u00e9\u00e9\u00e9"}}}, "'key-one'"),
    ],
)
def test_a_document_the_economics_reader_refuses_is_refused_and_the_key_is_named(document, names):
    with pytest.raises(ValueError):
        economics_reader(document)
    with pytest.raises(keyring.KeyringUnreadable, match=names) as refused:
        keyring._published_keys(document)
    for text in ("not-base64!", "\u00e9", _text(1)):
        assert text not in str(refused.value)


def test_a_status_that_is_not_a_word_is_refused_by_the_keys_name():
    with pytest.raises(keyring.KeyringUnreadable, match="'key-one'"):
        keyring._published_keys({"keys": {"key-one": _entry(status=["active"])}})


def test_the_configured_keyring_says_which_key_it_could_not_read(settings):
    document = claims_files.published()
    document["roles"]["claims-signer"]["keys"]["key-one"] = {"public_key": "not-base64!", "status": "active"}
    settings.CLAIMS_FILE_KEYRING = document
    with pytest.raises(keyring.KeyringUnreadable, match="cannot be read.*'key-one'") as refused:
        keyring.configured_keyring()
    assert "not-base64!" not in str(refused.value)
