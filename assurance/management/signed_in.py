"""Who runs a command: the account named with ``--as``, once its password, typed at the
terminal, authenticates it.

For every command that records who did something. It imports nothing of Economic Exposure, so a
command that has nothing to do with it runs without it.
"""

from __future__ import annotations

import getpass
import sys

from django.contrib.auth import authenticate
from django.core.management.base import CommandError


def _typed_password(username: str) -> str:
    """The ``--as`` account's password, typed at the terminal. Never an argument and
    never the environment; and not a pipe either, which is how one would be read
    from a file or a variable."""
    if not sys.stdin.isatty():
        raise CommandError(
            "refused, nothing was written: the --as account's password is typed at a terminal, and stdin is not one"
        )
    try:
        return getpass.getpass(f"Password for {username}: ")
    except (EOFError, KeyboardInterrupt):
        raise CommandError("refused, nothing was written: no password was typed") from None


def signed_in(username: str):
    """The ``--as`` account, once its password authenticates it."""
    password = _typed_password(username)
    account = authenticate(username=username, password=password)
    if account is None:
        raise CommandError(
            "refused, nothing was written: the --as account and the password typed do not authenticate "
            "(no such account, the wrong password, or an account that is not active)"
        )
    return account
