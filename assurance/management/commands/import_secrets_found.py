"""Record what Achilles found in a file a customer handed in.

    python -m achilles.handed_in export.jsonl --format jsonl > found.json      (where the file is)
    manage.py import_secrets_found found.json --deployment <uuid> --place "trace export" --as <username>

The document says which kinds of secret the file holds and where, never what they are, and one
that says more is refused (:mod:`assurance.advisories.secrets_found`). The file itself is not
asked for. ``--as`` names the admin it is recorded under, whose password is typed at the
terminal. A refusal names its code and records nothing.
"""

from __future__ import annotations

import uuid

from django.core.management.base import BaseCommand, CommandError
from django.db import OperationalError

from assurance.advisories import intake, packing, secrets_found
from assurance.management.commands.raise_source_trust import _signed_in
from assurance.models import Deployment


class Command(BaseCommand):
    help = "Record which kinds of secret a handed-in file holds and where, as an admin whose password you type."

    def add_arguments(self, parser):
        parser.add_argument("path", help="The document Achilles wrote.")
        parser.add_argument("--deployment", required=True, help="The deployment's uuid.")
        parser.add_argument("--place", required=True, help='What the file is of, on one line: "trace export, December".')
        parser.add_argument("--as", dest="as_user", required=True, help="The admin it is recorded under.")

    def handle(self, *args, **options):
        try:
            wanted = uuid.UUID(options["deployment"])
        except ValueError:
            raise CommandError("refused, nothing was written: --deployment is not a uuid") from None
        try:
            with open(options["path"], "rb") as handle:
                raw = handle.read(secrets_found.MAX_BYTES + 1)
        except OSError as exc:
            raise CommandError(f"the file could not be read ({exc.strerror}); nothing was written") from None
        account = _signed_in((options["as_user"] or "").strip())
        if not account.is_admin:
            raise CommandError("refused, nothing was written: only an admin records what was found")
        deployment = Deployment.objects.filter(uuid=wanted).first()
        if deployment is None:
            raise CommandError("refused, nothing was written: there is no such deployment")
        try:
            row = secrets_found.record(
                raw, deployment=deployment, place=options["place"], by_ref=f"user:{account.pk}"
            )
        except secrets_found.SecretsRefused as refused:
            raise CommandError(f"refused, nothing was written: {refused.code}: {refused}") from None
        except (intake.PlaceRefused, packing.TooLarge) as refused:
            raise CommandError(f"refused, nothing was written: {refused}") from None
        except OperationalError:
            raise CommandError("the database was busy and nothing was written; run the command again") from None
        read = "read whole" if row.whole else f"not read whole ({row.why})"
        self.stdout.write(f"recorded {row.uuid}: {row.secrets} secret(s) in {row.records} record(s), {read}")
