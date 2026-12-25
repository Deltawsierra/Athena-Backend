"""Record a signed claims file from disk, as an admin, from the operator's shell.

    manage.py record_claims_file <path> --as <username>

The file holds the signed envelope. The same checks, codes and one insert as the route
(:func:`claimsfile.recording.record`); the subject is the one the file names. ``--as``
names the account the version is recorded under, and the operator proves they hold it:
the account's password is read with getpass, at a terminal only, never from an argument,
the environment or a pipe, and is never printed or logged. A refusal names its code and
records nothing.
"""

from __future__ import annotations

import getpass
import sys

from django.contrib.auth import authenticate
from django.core.management.base import BaseCommand, CommandError
from django.db import OperationalError

from claimsfile.recording import ClaimsFileRefused, record, require_format


def _typed_password(username: str) -> str:
    """The ``--as`` account's password, typed at the terminal. A pipe is refused: it is how
    a password would be read from a file or a variable."""
    if not sys.stdin.isatty():
        raise CommandError(
            "refused, nothing was recorded: the --as account's password is typed at a terminal, and stdin is not one"
        )
    try:
        return getpass.getpass(f"Password for {username}: ")
    except (EOFError, KeyboardInterrupt):
        raise CommandError("refused, nothing was recorded: no password was typed") from None


def _signed_in(username: str):
    """The ``--as`` account, once its password authenticates it. It accepts and refuses
    what ``raise_source_trust`` does
    (``tests/test_the_claims_command_signs_in_as_the_trust_command_does.py``)."""
    account = authenticate(username=username, password=_typed_password(username))
    if account is None:
        raise CommandError(
            "refused, nothing was recorded: the --as account and the password typed do not authenticate "
            "(no such account, the wrong password, or an account that is not active)"
        )
    return account


def _said(refused: ClaimsFileRefused) -> CommandError:
    lines = [f"  {each['code']} at {each['field']}: {each['reason']}" for each in refused.refusals]
    return CommandError("\n".join([f"refused, nothing was recorded: {refused.code}", *lines]))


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
            require_format()
        except ClaimsFileRefused as refused:
            raise _said(refused) from None
        from mythos_core import claims_file as cf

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
            raise _said(refused) from None
        except OperationalError:
            raise CommandError("the database was busy and nothing was recorded; run the command again") from None
        self.stdout.write(f"recorded {row.subject} version {row.version}, {row.digest}")
