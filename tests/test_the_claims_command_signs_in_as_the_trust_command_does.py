"""The claims-file command signs its operator in as ``raise_source_trust`` does.

Each has a sign-in of its own, since the claims-file app imports nothing of the economics
package or its commands. This holds the two to the same answers: who is accepted, who is
refused and at which step, and that what was typed is never printed, logged or repeated.
"""

from __future__ import annotations

import getpass
import io
import logging
import sys

import pytest
from django.contrib.auth import get_user_model
from django.core.management.base import CommandError

from assurance.management.commands import raise_source_trust
from claimsfile.management.commands import record_claims_file

pytestmark = pytest.mark.django_db

User = get_user_model()
TYPED = "typed-at-the-prompt"
COMMANDS = pytest.mark.parametrize("command", [raise_source_trust, record_claims_file], ids=["trust", "claims"])


class _Terminal(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def people():
    for name, role, fields in (
        ("ada", User.Roles.ADMIN, {}),
        ("ana", User.Roles.ANALYST, {}),
        ("cid", User.Roles.ADMIN, {"is_active": False}),
    ):
        User.objects.create_user(username=name, password=TYPED, role=role, **fields)


def _typing(monkeypatch, answer, stdin=None):
    """The prompt answers ``answer``, or raises it. Returns the prompts shown."""
    prompts = []

    def typed(prompt="Password: ", stream=None):
        prompts.append(prompt)
        if isinstance(answer, type):
            raise answer
        return answer

    monkeypatch.setattr(sys, "stdin", _Terminal() if stdin is None else stdin)
    monkeypatch.setattr(getpass, "getpass", typed)
    return prompts


@COMMANDS
@pytest.mark.parametrize(
    ("username", "answer", "refused"),
    [
        ("ada", TYPED, None),
        # Who may record is the command's next question, and not the sign-in's.
        ("ana", TYPED, None),
        ("cid", TYPED, "do not authenticate"),
        ("ada", "another-word", "do not authenticate"),
        ("ada", "", "do not authenticate"),
        ("nobody", TYPED, "do not authenticate"),
        ("", TYPED, "do not authenticate"),
        ("ada", EOFError, "no password was typed"),
        ("ada", KeyboardInterrupt, "no password was typed"),
    ],
    ids=["admin", "analyst", "inactive", "wrong", "empty", "no account", "no name", "end of input", "interrupted"],
)
def test_both_commands_accept_and_refuse_the_same_sign_ins(
    people, monkeypatch, capfd, caplog, command, username, answer, refused
):
    prompts = _typing(monkeypatch, answer)
    with caplog.at_level(logging.DEBUG):
        if refused is None:
            assert command._signed_in(username).username == username
            said = ""
        else:
            with pytest.raises(CommandError, match=refused) as error:
                command._signed_in(username)
            said = str(error.value)
    assert prompts == [f"Password for {username}: "]
    out, err = capfd.readouterr()
    for typed in (TYPED, "another-word"):
        assert typed not in said + out + err + caplog.text


@COMMANDS
def test_both_commands_refuse_a_password_that_is_not_typed_at_a_terminal(people, monkeypatch, command):
    prompts = _typing(monkeypatch, TYPED, stdin=io.StringIO(f"{TYPED}\n"))
    with pytest.raises(CommandError, match="stdin is not one") as error:
        command._signed_in("ada")
    assert prompts == []
    assert sys.stdin.read() == f"{TYPED}\n", "the pipe was read"
    assert TYPED not in str(error.value)


@COMMANDS
def test_neither_command_has_an_option_that_takes_a_password(command):
    parser = command.Command().create_parser("manage.py", "command")
    assert [action.dest for action in parser._actions if "password" in f"{action.dest}{action.option_strings}"] == []
