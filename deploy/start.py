"""What the container runs: secrets are read from files, and then the program it was given is started.

This service reads its secrets from environment variables. A value in a run file is in ``docker
inspect`` and in every copy of that file, so each file in :data:`VALUES` is read into the variable it
is named after: ``DJANGO_SECRET_KEY``, ``CYBERENGINE_OPERATOR_KEY`` and so on.

A file that is empty, cannot be read or bears no variable's name is passed over and said, and the
start goes on: this service is where a pause and a stand-down are given, so a mail password that
cannot be read must not keep it down. What needs the missing one refuses by itself (without
``DJANGO_SECRET_KEY`` nothing starts). A variable the image or the run file sets is not taken from a
file, nor is one that changes how programs are loaded. No value is printed.

It then becomes the program (``exec``), so a signal reaches gunicorn and not this. It is over before
the first request, so no stop passes through it. It makes no table and runs no migration.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

VALUES = Path("/etc/athena-backend/values")
SERVES = ["./serve.sh"]

_A_VARIABLE = re.compile(r"[A-Z][A-Z0-9_]*")
_CHANGES_WHAT_RUNS = re.compile(r"(PATH|HOME|PYTHON.*|LD_.*|DYLD_.*)")


def _why_not(file: Path, environment: dict[str, str]) -> str | None:
    if not _A_VARIABLE.fullmatch(file.name) or _CHANGES_WHAT_RUNS.fullmatch(file.name):
        return "its name is no variable this takes"
    if file.name in environment:
        return "the image or the run file sets it"
    return None


def values_from_files(environment: dict[str, str], folder: Path = VALUES) -> list[str]:
    """Set in ``environment`` each variable a file in ``folder`` is named after. What was passed
    over, and why, in words that hold no value."""
    said = []
    try:
        files = sorted(folder.iterdir())
    except OSError as exc:
        return [f"{folder} cannot be read as uid {os.getuid()} ({type(exc).__name__})"]
    for file in files:
        why = _why_not(file, environment)
        value = ""
        if why is None:
            try:
                value = file.read_text(encoding="utf-8").strip()
                why = None if value else "it is empty"
            except (OSError, UnicodeError) as exc:
                why = f"uid {os.getuid()} cannot read it ({type(exc).__name__})"
        if why is None:
            environment[file.name] = value
        else:
            said.append(f"{file} was passed over: {why}")
    return said


if __name__ == "__main__":
    for line in values_from_files(os.environ):
        print(f"[START] {line}", file=sys.stderr, flush=True)
    program = sys.argv[1:] or SERVES
    os.execvp(program[0], program)
