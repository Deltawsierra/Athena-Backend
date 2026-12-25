"""Record a signed claims file from disk, as an admin, from the operator's shell.

    manage.py record_claims_file <path> --as <username>

The file holds the signed envelope. The same checks, codes and one insert as the route
(:func:`claimsfile.recording.record`); the subject is the one the file names. ``--as``
names the account the version is recorded under, and its password is typed at the
terminal, as for ``raise_source_trust``. A refusal names its code and records nothing.
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError
from django.db import OperationalError
from mythos_core import claims_file as cf

from assurance.management.commands.raise_source_trust import _signed_in
from claimsfile.recording import ClaimsFileRefused, record


class Command(BaseCommand):
    help = "Record a signed claims file from a file on disk, as an admin whose password you type."

    def add_arguments(self, parser):
        parser.add_argument("path", help="The file that holds the signed envelope.")
        parser.add_argument(
            "--as",
            dest="as_user",
            required=True,
            help="The admin account the version is recorded under; its password is asked for at the terminal.",
        )

    def handle(self, *args, **options):
        try:
            with open(options["path"], "rb") as handle:
                raw = handle.read(cf.MAX_ENVELOPE_BYTES + 1)
        except OSError as exc:
            raise CommandError(f"the file could not be read ({exc.strerror}); nothing was recorded") from None
        account = _signed_in((options["as_user"] or "").strip())
        if not (account.is_superuser or account.is_admin):
            raise CommandError("refused, nothing was recorded: only an admin records a claims file")
        try:
            row = record(None, raw, by=account)
        except ClaimsFileRefused as refused:
            lines = [f"  {each['code']} at {each['field']}: {each['reason']}" for each in refused.refusals]
            raise CommandError("\n".join([f"refused, nothing was recorded: {refused.code}", *lines])) from None
        except OperationalError:
            raise CommandError("the database was busy and nothing was recorded; run the command again") from None
        self.stdout.write(f"recorded {row.subject} version {row.version}, {row.digest}")
