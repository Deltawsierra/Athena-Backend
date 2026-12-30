"""``manage.py scan_permissions_key``: the key this service signs what a scan may do with.

``--new FILE`` makes one and writes it to a new file only its owner reads, for the operator to give this
service as ``SCAN_PERMISSIONS_SIGNING_KEY``. Without it, the public half of the key this service holds. Both print
the line the engine's configuration takes under ``scan_permissions.issuer_public_keys``, and never the key.
"""

import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.core.management.base import BaseCommand, CommandError
from mythos_core.outcome import key_id_for, raw_public_key

from assurance.scan_permissions import signing


class Command(BaseCommand):
    help = "Make the key that signs what a scan may do, or show the public half the engine is given."

    def add_arguments(self, parser):
        parser.add_argument("--new", metavar="FILE", help="write a new key to this file, which must not exist yet")

    def handle(self, *args, new=None, **options):
        if new:
            key = Ed25519PrivateKey.generate()
            try:
                held = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except OSError as exc:
                raise CommandError(f"The key was not written: {type(exc).__name__}.") from None
            with os.fdopen(held, "w", encoding="ascii") as file:
                file.write(key.private_bytes_raw().hex())
        else:
            try:
                key = signing._key()
            except signing.NoKey as none:
                raise CommandError(f"{none}.") from None
        public = raw_public_key(key)
        self.stdout.write(f'issuer_public_keys: {{"{key_id_for(public)}": "{public.hex()}"}}')
