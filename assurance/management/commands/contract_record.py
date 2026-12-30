"""``manage.py contract_record``: a customer's contract as a signed record, made by two of our people.

1. Each of the two makes a key once: ``--new KEYFILE``. It prints the line an operator puts into ``CONTRACT_KEYS``,
   under ``readers`` for whoever reads contracts, under ``checkers`` for whoever checks the record, and the key's id.
2. One writes what the contract says into a file, as the fields of ``mythos.standing-authorization/v1``, with the two
   key ids as ``read_by`` and ``checked_by``. A field left out is refused and never filled in.
3. Each signs on their own: ``--sign FILE --key KEYFILE``. The first signature is put into the file; with the second it
   is the record to enter at the console.

It keeps no key, prints none, asks nothing of the customer and stores nothing in the database.
"""

import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.core.management.base import BaseCommand, CommandError
from mythos_core.outcome import key_id_for, raw_public_key


class Command(BaseCommand):
    help = "Make a key for signing records of contracts, or sign one."

    def add_arguments(self, parser):
        parser.add_argument("--new", metavar="KEYFILE", help="write a new key to this file, which must not exist yet")
        parser.add_argument("--sign", metavar="FILE", help="add a signature to this record")
        parser.add_argument("--key", metavar="KEYFILE", help="the signer's own key")

    def handle(self, *args, new=None, sign=None, key=None, **options):
        if new:
            return self.make(new)
        if not (sign and key):
            raise CommandError("Name --new KEYFILE, or --sign FILE with --key KEYFILE.")
        try:
            private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(Path(key).read_text(encoding="ascii").strip()))
            held = json.loads(Path(sign).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CommandError(f"The key or the record could not be read: {type(exc).__name__}.") from None
        self.add(Path(sign), private, held)

    def make(self, where):
        key = Ed25519PrivateKey.generate()
        try:
            held = os.open(where, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError as exc:
            raise CommandError(f"The key was not written: {type(exc).__name__}.") from None
        with os.fdopen(held, "w", encoding="ascii") as file:
            file.write(key.private_bytes_raw().hex())
        public = raw_public_key(key)
        self.stdout.write(f'"<person>": ["{public.hex()}"]\nkey id: {key_id_for(public)}')

    def add(self, where, private, held):
        from mythos_core import standing_authorization as core

        signed = held.get("signatures", []) if isinstance(held, dict) and "document" in held else []
        fields = held["document"] if signed else held
        try:
            document = core.build_standing_document(core.AUTHORIZATION_SCHEMA, fields)
            signed = [*signed, core.standing_signature_of(document, private)]
            if len({one["keyid"] for one in signed}) != len(signed):
                raise CommandError("This key has signed already. The other person signs with their own.")
            wanted = {document["read_by"], document["checked_by"], document["customer_key"]} - {None}
            if signed[-1]["keyid"] not in wanted:
                raise CommandError("The record does not name this key as the one that read or checked it.")
            whole = len(signed) == len(wanted)
            written = core.standing_envelope_of(document, signed) if whole else {"document": document, "signatures": signed}
        except (ValueError, KeyError, TypeError) as exc:
            raise CommandError(f"Not signed: {exc}") from None
        where.write_text(json.dumps(written, indent=2), encoding="utf-8")
        self.stdout.write("Signed by all. Enter this file at the console." if whole else "Signed. The other person signs this file next.")
