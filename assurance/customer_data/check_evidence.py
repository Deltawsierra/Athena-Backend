#!/usr/bin/env python3
"""Check a customer's evidence without any service that made it.

    python check_evidence.py EVIDENCE.zip
    python check_evidence.py EVIDENCE.zip --digest SHA256 --keyring KEYRING.json

EVIDENCE.zip is what ``manage.py take_out_evidence`` wrote, or the folder it unpacks to. This
file is in it. It needs Python 3.9 or later and nothing else, and it asks no network. To check
signatures it uses the ``cryptography`` package where it is installed, and says so where it is not.

What it reads:

* every file the manifest names is there, with the size and the SHA-256 it names, and there is
  no file besides;
* every record is one line of JSON, and there are as many as the manifest says;
* every link from one record to another leads to a record that is here, or is counted as one
  that leads out;
* every signed paper has the form of one (DSSE), and with ``--keyring`` whether one of those
  keys signed it. Get the keys from whoever signed, and not from the place this file came from.

``--digest`` is the number that was read out to you when the evidence was handed over: the
SHA-256 of ``manifest.json``. Without it nothing shows that the whole was not made again.

Exit status: 0 whole, 1 not whole or not what was handed over, 2 it could not be read.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import sys
import zipfile

SCHEMA = "mythos.customer-evidence/1"
MANIFEST = "manifest.json"
#: More than this in one file is not read: 2 GiB.
MOST_BYTES = 2 * 1024 ** 3
MOST_SAID = 20


class Unreadable(Exception):
    pass


class Evidence:
    """The files of a zip or a folder, by their names in it."""

    def __init__(self, path: str):
        self.zip = None
        if os.path.isdir(path):
            self.root = path
            self.names = sorted(
                os.path.relpath(os.path.join(folder, name), path).replace(os.sep, "/")
                for folder, _folders, names in os.walk(path) for name in names
            )
        else:
            try:
                self.zip = zipfile.ZipFile(path)
            except (OSError, zipfile.BadZipFile) as exc:
                raise Unreadable(f"{path} is neither a folder nor a zip that can be read: {exc}") from None
            self.names = [each for each in self.zip.namelist() if not each.endswith("/")]

    def open(self, name: str):
        return self.zip.open(name) if self.zip else open(os.path.join(self.root, *name.split("/")), "rb")

    def read(self, name: str) -> bytes:
        with self.open(name) as handle:
            return handle.read(MOST_BYTES)


def digest_of_paper(value) -> str:
    """The digest a removal's list names a signed paper by: its JSON with keys in order, no
    spaces, in UTF-8."""
    said = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(said.encode("utf-8")).hexdigest()


def check(path: str, *, digest: str | None = None, keyring: str | None = None) -> tuple[list[str], list[str]]:
    """What is wrong, and what there is to know."""
    evidence = Evidence(path)
    if MANIFEST not in evidence.names:
        raise Unreadable(f"there is no {MANIFEST}")
    raw = evidence.read(MANIFEST)
    try:
        manifest = json.loads(raw)
        files, tables = manifest["files"], manifest["tables"]
        if manifest["schema"] != SCHEMA:
            raise Unreadable(f"the manifest is of {manifest['schema']!r}, and this checks {SCHEMA}")
    except (ValueError, KeyError, TypeError) as exc:
        raise Unreadable(f"{MANIFEST} is not one: {type(exc).__name__}") from None
    wrong, known = [], [f"manifest sha256 {hashlib.sha256(raw).hexdigest()}"]
    if digest is None:
        known.append("no --digest was given: nothing here shows that the whole was not made again")
    elif digest.lower().replace("sha256:", "") != hashlib.sha256(raw).hexdigest():
        wrong.append("the manifest is not the one whose digest you were given")
    wrong += _files(evidence, files)
    if not wrong:
        wrong_rows, about_rows = _records(evidence, tables)
        wrong += wrong_rows
        known += about_rows
        wrong_papers, about_papers = _papers(evidence, manifest.get("signed_papers") or [], keyring)
        wrong += wrong_papers
        known += about_papers
    for each in manifest.get("not_here") or []:
        known.append(f"not in this evidence: {each}")
    return wrong, known


def _files(evidence: Evidence, files) -> list[str]:
    wrong, named = [], {MANIFEST}
    for entry in files:
        name = entry["path"]
        named.add(name)
        if name.startswith("/") or ".." in name.split("/"):
            wrong.append(f"{name} names a place outside")
            continue
        if name not in evidence.names:
            wrong.append(f"{name} is missing")
            continue
        seen, size = hashlib.sha256(), 0
        with evidence.open(name) as handle:
            while part := handle.read(1 << 20):
                seen.update(part)
                size += len(part)
        if (seen.hexdigest(), size) != (entry["sha256"], entry["bytes"]):
            wrong.append(f"{name} was changed")
    wrong += [f"{name} is not in the manifest" for name in sorted(set(evidence.names) - named)]
    if len(evidence.names) != len(set(evidence.names)):
        wrong.append("a file is in the zip twice")
    return wrong


def _records(evidence: Evidence, tables) -> tuple[list[str], list[str]]:
    wrong, known, ids, links = [], [], {}, []
    total = 0
    for table in tables:
        held = ids.setdefault(table["table"], set())
        points = {column["name"]: column["to"] for column in table["columns"] if column.get("to")}
        rows = 0
        with evidence.open(table["file"]) as handle:
            for number, line in enumerate(handle, start=1):
                try:
                    row = json.loads(line)
                    held.add(row["id"])
                except (ValueError, KeyError, TypeError):
                    wrong.append(f"{table['file']}, line {number}, is not a record")
                    continue
                rows += 1
                links += [(to, row[name]) for name, to in points.items() if row.get(name) is not None]
        total += rows
        if rows != table["rows"]:
            wrong.append(f"{table['file']} holds {rows} records, and the manifest says {table['rows']}")
    out: dict[str, int] = {}
    for to, value in links:
        if value not in ids.get(to, ()):
            out[to] = out.get(to, 0) + 1
    known.append(f"{total} records of {len(tables)} kinds, {len(links)} links between them")
    for to, number in sorted(out.items()):
        known.append(f"{number} links lead to a {to} that is not here")
    return wrong[:MOST_SAID], known


def _keys(path: str | None) -> list[tuple[str, bytes, str]]:
    """Every Ed25519 public key in a published keyring, with its id and its status."""
    if path is None:
        return []
    try:
        with open(path, "rb") as handle:
            document = json.load(handle)
    except (OSError, ValueError) as exc:
        raise Unreadable(f"the keyring could not be read: {exc}") from None
    found, todo = [], [document]
    while todo:
        value = todo.pop()
        if isinstance(value, dict):
            if isinstance(value.get("public_key"), str):
                try:
                    material = base64.b64decode(value["public_key"], validate=True)
                except (binascii.Error, ValueError):
                    material = b""
                if len(material) == 32:
                    found.append((str(value.get("key_id") or "a key"), material, str(value.get("status") or "")))
            todo += list(value.values())
        elif isinstance(value, list):
            todo += value
    if not found:
        raise Unreadable("the keyring holds no Ed25519 public key")
    return found


def _papers(evidence: Evidence, papers, keyring) -> tuple[list[str], list[str]]:
    wrong, known, checked = [], [], 0
    keys = _keys(keyring)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        Ed25519PublicKey = None
    for entry in papers:
        try:
            envelope = json.loads(evidence.read(entry["path"]))
            payload = base64.b64decode(envelope["payload"], validate=True)
            kind = envelope["payloadType"].encode()
            signatures = [base64.b64decode(each["sig"], validate=True) for each in envelope["signatures"]]
        except (KeyError, TypeError, ValueError, AttributeError):
            wrong.append(f"{entry['path']} is not a signed paper")
            continue
        if digest_of_paper(envelope) != entry["digest"]:
            wrong.append(f"{entry['path']} is not the paper the manifest names")
        if not keys or Ed25519PublicKey is None:
            continue
        said = b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)
        by = None
        for key_id, material, status in keys:
            for signature in signatures:
                try:
                    Ed25519PublicKey.from_public_bytes(material).verify(signature, said)
                except InvalidSignature:
                    continue
                by = f"{key_id}{f' ({status})' if status else ''}"
        if by is None:
            wrong.append(f"{entry['path']} is signed by none of the keys you gave")
        else:
            checked += 1
            known.append(f"{entry['path']} is signed by {by}")
    if papers and not keys:
        known.append(f"{len(papers)} signed papers: no --keyring was given, so no signature was checked")
    elif papers and Ed25519PublicKey is None:
        known.append(f"{len(papers)} signed papers: no signature was checked, because cryptography is not installed")
    elif papers:
        known.append(f"{checked} of {len(papers)} signatures were checked and hold")
    return wrong, known


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("evidence", help="the zip, or the folder it unpacks to")
    parser.add_argument("--digest", help="the SHA-256 of manifest.json that you were given")
    parser.add_argument("--keyring", help="a JSON file with the signer's public keys")
    args = parser.parse_args(argv)
    try:
        wrong, known = check(args.evidence, digest=args.digest, keyring=args.keyring)
    except (Unreadable, OSError, zipfile.BadZipFile) as exc:
        print(f"NOT READ: {exc}")
        return 2
    print("NOT WHOLE" if wrong else "WHOLE")
    for each in wrong[:MOST_SAID]:
        print(f"  wrong: {each}")
    if len(wrong) > MOST_SAID:
        print(f"  and {len(wrong) - MOST_SAID} more")
    for each in known:
        print(f"  {each}")
    print("  This shows that nothing was changed since the evidence was made. It does not show that it is right.")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
